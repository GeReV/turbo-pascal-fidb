"""7.x System entries past the SYSTEM.PAS externals, named from the RTL source (synthetic)."""
import struct
from pathlib import Path

import pytest

from tpfidb.rtlnames import (Proposal, asm_code_labels, asm_publics, link_modules, omf_publics,
                             propose, read_rows, reviewed)
from tpfidb.tpu import Block, Entry, SystemUnit

SYSPAS = """
{$IFDEF DPMI}
{$L DAPP.OBP}
{$ENDIF}
{$IFDEF MSDOS}
{$L MAIN.OBJ}   { main }
{$L EMU.OBJ}
{$ENDIF}
{$IFNDEF Windows}
{$IFDEF DPMI}
{$L WMEM.OBP}
{$ELSE}
{$L HEAP.OBJ}
{$ENDIF}
{$ELSE}
{$L WAPP.OBW}
{$ENDIF}
{$L LAST.OBJ}
"""


def test_link_modules_follow_the_msdos_branch():
    assert link_modules(SYSPAS, {"MSDOS"}) == ["MAIN", "EMU", "HEAP", "LAST"]


MAIN_ASM = """
        PUBLIC  InitTurbo,HaltError
        PUBLIC  Terminate, PrintString
InitTurbo:
        MOV     AX,1
HaltError:
        POP     CX
Terminate:
        MOV     AH,4CH
PrintString     PROC NEAR
        RET
PrintString     ENDP
Data    DW      0
"""


def test_asm_publics_and_labels():
    assert asm_publics(MAIN_ASM) == ["InitTurbo", "HaltError", "Terminate", "PrintString"]
    labels = asm_code_labels(MAIN_ASM)
    assert labels["TERMINATE"] == ("Terminate", 8)
    assert labels["PRINTSTRING"] == ("PrintString", 10)
    assert "DATA" not in labels


def _omf_pubdef(names):
    body = bytes([0, 1])  # group 0, segment 1
    for n, off in names:
        body += bytes([len(n)]) + n.encode() + struct.pack("<H", off) + b"\x00"
    body += b"\x00"  # checksum
    return bytes([0x90]) + struct.pack("<H", len(body)) + body


def test_omf_publics():
    data = b"\x80\x03\x00\x01A\x00" + _omf_pubdef([("E_ENTRY", 0x20e0), ("E_SHORT", 0x1db0)])
    assert omf_publics(data) == {"E_ENTRY": 0x20e0, "E_SHORT": 0x1db0}


def _unit(blocks):
    """blocks: list of [(index, offset), ...] per block; sizes 0x400."""
    entries = [Entry(i, b, o) for b, es in enumerate(blocks) for i, o in es]
    return SystemUnit("TPUQ", [Block(b, 0x400, bytes(0x400), []) for b in range(len(blocks))],
                      sorted(entries, key=lambda e: e.index))


def _rtl(tmp_path, emu_obj=b""):
    (tmp_path / "MAIN.ASM").write_text(MAIN_ASM)
    (tmp_path / "EMU.OBJ").write_bytes(emu_obj or _omf_pubdef([("E_ENTRY", 0x20e0)]))
    (tmp_path / "HEAP.ASM").write_text("  PUBLIC NewPtr,NewMemory,DisMemory\nNewPtr:\n"
                                       "NewMemory:\nDisMemory:\n")
    (tmp_path / "LAST.ASM").write_text("  PUBLIC ClearDSeg, Extra\nClearDSeg:\nExtra:\n")
    (tmp_path / "INIT.ASM").write_text("  EXTRN E_Entry:FAR\n")
    return tmp_path


EXT = ["InitTurbo", "HaltError", "NewPtr"]  # entries 1..3 are SYSTEM.PAS externals


def test_propose_by_label_order_and_pubdef_offset(tmp_path):
    unit = _unit([[(1, 0), (2, 0x10), (5, 0x20), (4, 0x30)],   # MAIN: Terminate, PrintString
                  [(6, 0x20e0), (7, 0x100)],                     # EMU (OBJ only)
                  [(3, 0), (9, 0x40), (8, 0x80)],                # HEAP
                  [(10, 0)]])                                    # LAST: 2 PUBLICs, 1 entry
    got, unnamed = propose(unit, EXT, ["MAIN", "EMU", "HEAP", "LAST"], _rtl(tmp_path))
    by = {p.index: p for p in got}
    assert {k: p.name for k, p in by.items()} == {5: "Terminate", 4: "PrintString",
                                                  6: "E_Entry", 9: "NewMemory", 8: "DisMemory"}
    assert by[5].where == "MAIN.ASM:8" and by[6].where == "EMU.OBJ PUBDEF E_ENTRY @20e0"
    assert by[5].block == 0 and by[5].offset == 0x20 and by[5].module == "MAIN"
    # 7: no PUBDEF at its offset; 10: LAST has 2 candidate labels for 1 entry -> no name
    assert {u[0] for u in unnamed} == {7, 10}


def test_propose_refuses_when_label_order_contradicts_offsets(tmp_path):
    # known HaltError (line 6) must come after the entry placed before it
    unit = _unit([[(1, 0x10), (2, 0), (4, 0x20), (5, 0x30)], [], [(3, 0)], []])
    got, unnamed = propose(unit, EXT, ["MAIN", "EMU", "HEAP", "LAST"], _rtl(tmp_path))
    assert not [p for p in got if p.block == 0]
    assert {u[0] for u in unnamed} >= {4, 5}


def test_rows_and_reviewed_filter(tmp_path):
    p = tmp_path / "h.csv"
    p.write_text("version,index,name,evidence,reviewer\n"
                 "70,155,ClearDSeg,e,controller+review\n70,156,PrintString,e,pending\n"
                 "701,155,ClearDSeg,e,controller+review\n")
    rows = read_rows(p)
    assert reviewed(rows, "70") == {155: "ClearDSeg"}
    assert reviewed(rows, "701") == {155: "ClearDSeg"}
    for bad in ("70,155,X,e,someone\n", "60-1990,155,X,e,pending\n", "70,x,X,e,pending\n",
                "70,155,,e,pending\n", "70,155,X,e,pending\n70,155,Y,e,pending\n"):
        p.write_text("version,index,name,evidence,reviewer\n" + bad)
        with pytest.raises(ValueError):
            read_rows(p)


def test_rtl_rows_place_reviewed_names_and_skip_taken_addresses():
    from tpfidb.rtlnames import rtl_rows
    dropped = []
    rows = rtl_rows({155: "ClearDSeg", 156: "PrintString", 157: "Alias"},
                    {155: "1000:0010", 156: "1000:0020", 157: "1000:0010"}, {"1000:0020"}, dropped)
    assert [(r.address, r.name, r.unit, r.source) for r in rows] == \
        [("1000:0010", "ClearDSeg", "System", "rtl")]
    assert [d[0] for d in dropped] == [156, 157]
    assert rtl_rows({160: "X"}, {}, set(), indices={160}) == []  # block not linked here
    with pytest.raises(ValueError):
        rtl_rows({999: "X"}, {}, set(), indices={160})


def test_rtl_rows_report_entries_whose_block_is_not_linked():
    from tpfidb.rtlnames import rtl_rows
    skipped = []
    rows = rtl_rows({155: "ClearDSeg", 160: "PrintString", 170: "RealAdd"}, {155: "1000:0010"},
                    set(), None, {155, 160, 170}, skipped)
    assert [r.name for r in rows] == ["ClearDSeg"]
    assert skipped == [(160, "PrintString"), (170, "RealAdd")]
