"""rtlalign: place RTL source labels in compiled code by instruction alignment.

Synthetic ASM here is written for the tests; the bytes are hand-assembled from a few opcodes.
Tests on Borland files compare local files at run time and skip when they are absent.
"""
import csv
import functools
import shutil
import subprocess
from pathlib import Path

import pytest

from tpfidb import rtlalign, rtlnames, rtlsrc
from tpfidb.names import NameRow, read_names
from tpfidb.tpmap import Segment, TpMap
from tpfidb.tpu import Block, Entry, SystemUnit, read_system_unit

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "local/build"
SCRIPT = ROOT / "scripts/tpalign"

MOV_AH_0F = bytes([0xB4, 0x0F])
INT_10 = bytes([0xCD, 0x10])
RET = bytes([0xC3])
NOP = bytes([0x90])
needs_ndisasm = pytest.mark.skipif(shutil.which("ndisasm") is None, reason="host ndisasm absent")


def _call(frm: int, to: int) -> bytes:
    return bytes([0xE8]) + ((to - frm - 3) & 0xFFFF).to_bytes(2, "little")


def _mod(body: str) -> rtlsrc.AsmModule:
    return rtlsrc.parse_asm("CODE\tSEGMENT\tBYTE PUBLIC\n" + body + "CODE\tENDS\n\tEND\n", "T")


TWO = ("\tPUBLIC\tFoo\n"
       "Foo:\n\tMOV\tAH,0FH\n\tRET\n"
       "Bar:\n\tMOV\tAH,0FH\n@@1:\tINT\t10H\n\tRET\n")


def _by(pl):
    return {p.label: p for p in pl}


@needs_ndisasm
def test_disasm_mnemonics_lengths_and_canon():
    code = MOV_AH_0F + bytes([0xF3, 0xA4, 0x74, 0x00, 0xCB]) + RET
    d = rtlalign.disasm(code, org=0x10)
    assert [(i.offset, i.length, i.mnemonic) for i in d] == [
        (0x10, 2, "MOV"), (0x12, 2, "REP MOVSB"), (0x14, 2, "JZ"), (0x16, 1, "RETF"),
        (0x17, 1, "RET")]


@needs_ndisasm
def test_place_clean_and_start():
    m = _mod(TWO)
    pl = _by(rtlalign.place(m, MOV_AH_0F + RET + MOV_AH_0F + INT_10 + RET, {}, 0, 8))
    assert (pl["Foo"].status, pl["Foo"].offset, pl["Foo"].equal, pl["Foo"].total) == ("clean", 0, 2, 2)
    assert (pl["Bar"].status, pl["Bar"].offset, pl["Bar"].equal, pl["Bar"].total) == ("clean", 3, 3, 3)
    assert "@@1" not in pl   # locals are never placements
    # Bar's second instruction differs: the label still aligns at its start, the body does not
    pl = _by(rtlalign.place(m, MOV_AH_0F + RET + MOV_AH_0F + NOP + RET, {}, 0, 7))
    assert pl["Foo"].status == "clean"
    assert (pl["Bar"].status, pl["Bar"].offset, pl["Bar"].equal, pl["Bar"].total) == ("start", 3, 2, 3)


@needs_ndisasm
def test_place_unplaced_when_first_instruction_differs():
    m = _mod(TWO)
    pl = _by(rtlalign.place(m, MOV_AH_0F + RET + NOP + INT_10 + RET, {}, 0, 7))
    assert pl["Foo"].status == "clean"
    assert (pl["Bar"].status, pl["Bar"].offset, pl["Bar"].equal) == ("unplaced", None, 2)


@needs_ndisasm
def test_data_label_is_never_placed():
    # the data's size is not known (a symbolic DUP count): its bytes are unmatched code just
    # before Bar, so Bar's entry is not trusted
    m = _mod("Foo:\n\tMOV\tAH,0FH\n\tRET\nTab\tDB\tN DUP (1)\nBar:\n\tRET\n")
    assert m.data_before == {2: None}
    pl = _by(rtlalign.place(m, MOV_AH_0F + RET + bytes([1, 2]) + RET, {}, 0, 6))
    assert (pl["Tab"].status, pl["Tab"].offset, pl["Tab"].kind) == ("data", None, "data")
    assert (pl["Bar"].status, pl["Bar"].offset, pl["Bar"].candidates) == ("boundary", None, (3, 5))


@needs_ndisasm
def test_data_of_known_size_is_stepped_over():
    # 3 data bytes whose decoding swallows Bar's first instruction: with the size known, the
    # data range is cut out after Foo's matched RET and Bar is decoded from its real start
    m = _mod("Foo:\n\tMOV\tAH,0FH\n\tRET\nTab\tDB\t1,2,3\nBar:\n\tMOV\tAH,0FH\n\tRET\n")
    assert m.data_before == {2: 3}
    code = MOV_AH_0F + RET + bytes([1, 2, 3]) + MOV_AH_0F + RET
    assert [d.offset for d in rtlalign.disasm(code)][:4] == [0, 2, 3, 5]   # desynchronised
    pl = _by(rtlalign.place(m, code, {}, 0, len(code)))
    # the declared bytes match, but bytes the source does not declare could follow them:
    # Bar's offset needs an independent reference (fix round 2), here a TPU entry
    assert (pl["Bar"].status, pl["Bar"].candidates) == ("boundary", (3, 6))
    pl = _by(rtlalign.place(m, code, {}, 0, len(code), {6}))
    assert (pl["Bar"].status, pl["Bar"].offset, pl["Bar"].equal) == ("clean", 6, 2)
    assert pl["Foo"].status == "clean"
    # extra code after the data is still a gap: Bar is not trusted
    code2 = MOV_AH_0F + RET + bytes([1, 2, 3]) + NOP + MOV_AH_0F + RET
    pl = _by(rtlalign.place(m, code2, {}, 0, len(code2)))
    assert (pl["Bar"].status, pl["Bar"].candidates) == ("boundary", (6, 7))


@needs_ndisasm
def test_data_is_not_stepped_over_when_the_instruction_before_is_unmatched():
    m = _mod("Foo:\n\tMOV\tAH,0FH\n\tPUSH\tAX\nTab\tDB\t1,2,3\nBar:\n\tMOV\tAH,0FH\n\tRET\n")
    code = MOV_AH_0F + NOP + bytes([1, 2, 3]) + MOV_AH_0F + RET
    pl = _by(rtlalign.place(m, code, {}, 0, len(code)))
    assert pl["Bar"].status != "clean"


def test_data_before_sizes():
    m = _mod("Foo:\n\tRET\nA\tDB\t'ab',0\nB\tDW\t2 DUP (?)\nC\tLABEL\tBYTE\n\tDT\t1E8\n"
             "Bar:\n\tRET\n\tEVEN\nBaz:\n\tRET\n")
    assert m.data_before == {1: 3 + 4 + 10, 2: None}


@needs_ndisasm
def test_labels_sharing_an_instruction_share_offset_and_span():
    m = _mod("Foo:\nAlias:\n\tMOV\tAH,0FH\n\tRET\nBar:\n\tRET\n")
    pl = _by(rtlalign.place(m, MOV_AH_0F + RET + RET, {}, 0, 4))
    for lab in ("Foo", "Alias"):
        assert (pl[lab].status, pl[lab].offset, pl[lab].total) == ("clean", 0, 2)


@needs_ndisasm
def test_code_label_without_instruction_is_unplaced():
    m = _mod("Foo:\n\tRET\nTail:\n")
    pl = _by(rtlalign.place(m, RET, {}, 0, 1))
    assert (pl["Tail"].status, pl["Tail"].offset, pl["Tail"].total) == ("unplaced", None, 0)


@needs_ndisasm
def test_anchor_order_contradiction_raises():
    m = _mod(TWO)
    code = MOV_AH_0F + RET + MOV_AH_0F + INT_10 + RET
    with pytest.raises(rtlalign.AlignError, match="order"):
        rtlalign.place(m, code, {"FOO": 3, "BAR": 0}, 0, 8)
    with pytest.raises(rtlalign.AlignError, match="NOPE"):
        rtlalign.place(m, code, {"NOPE": 3}, 0, 8)
    with pytest.raises(rtlalign.AlignError):
        rtlalign.place(m, code, {"BAR": 9}, 0, 8)   # outside [start, end)


@needs_ndisasm
def test_spans_are_disassembled_from_each_anchor():
    # a data byte (an opcode that swallows two bytes) between Foo and Bar, of a size the
    # source does not give (so no data resynchronisation)
    m = _mod("Foo:\n\tMOV\tAH,0FH\n\tRET\nTab\tDB\tN DUP (0B8H)\nBar:\n\tMOV\tAH,0FH\n\tINT\t10H\n\tRET\n")
    code = MOV_AH_0F + RET + bytes([0xB8]) + MOV_AH_0F + INT_10 + RET
    free = _by(rtlalign.place(m, code, {}, 0, len(code)))
    assert free["Bar"].offset != 4     # one stream from 0 is desynchronised by the data byte
    pl = _by(rtlalign.place(m, code, {"BAR": 4}, 0, len(code)))
    assert (pl["Bar"].status, pl["Bar"].offset, pl["Bar"].equal, pl["Bar"].total) == ("clean", 4, 3, 3)
    # Foo's span ends in a data byte of unknown size before the anchor: unexplained code, so
    # Foo is not trusted (fix round 2)
    assert pl["Foo"].status == "boundary"
    assert (pl["Foo"].prev_anchor, pl["Foo"].next_anchor) == ("", "Bar")
    assert (pl["Bar"].prev_anchor, pl["Bar"].next_anchor) == ("Bar", "")


@needs_ndisasm
def test_anchor_whose_instruction_does_not_align_keeps_map_offset():
    m = _mod(TWO)
    pl = _by(rtlalign.place(m, MOV_AH_0F + RET + NOP + NOP + RET, {"BAR": 3}, 0, 6))
    assert (pl["Bar"].status, pl["Bar"].offset) == ("anchor", 3)


@needs_ndisasm
def test_anchor_that_aligns_later_reports_where_it_landed():
    # the anchor offset sits on an extra NOP: Bar's instruction aligns one instruction later,
    # and the placement says so (tpalign exits 1 on this)
    m = _mod(TWO)
    pl = _by(rtlalign.place(m, MOV_AH_0F + RET + NOP + MOV_AH_0F + INT_10 + RET, {"BAR": 3}, 0, 9))
    assert (pl["Bar"].status, pl["Bar"].offset) == ("clean", 4)


@needs_ndisasm
def test_code_only_instruction_before_a_label_is_boundary():
    # code the source does not have sits between Foo's last match and Bar's first: Bar's
    # source MOV matches, but the entry could be the extra instruction (cf. a split MOV ES)
    m = _mod(TWO)
    pl = _by(rtlalign.place(m, MOV_AH_0F + RET + NOP + MOV_AH_0F + INT_10 + RET, {}, 0, 9))
    assert pl["Foo"].status == "clean"
    assert (pl["Bar"].status, pl["Bar"].offset, pl["Bar"].candidates) == ("boundary", None, (3, 4))
    assert "0000:" not in rtlalign.crt_csv([pl["Bar"]]).splitlines()[1]


CALLER = "Foo:\n\tCALL\tBar\n\tRET\nBar:\n\tMOV\tAH,0FH\n\tINT\t10H\n\tRET\n"


@needs_ndisasm
def test_call_gate_passes_and_fails():
    m = _mod(CALLER)
    body = MOV_AH_0F + INT_10 + RET
    ok = _by(rtlalign.place(m, _call(0, 4) + RET + body, {}, 0, 9))
    assert (ok["Bar"].status, ok["Bar"].offset, ok["Bar"].call_mismatch) == ("clean", 4, [])
    bad = _by(rtlalign.place(m, _call(0, 6) + RET + body, {}, 0, 9))
    assert bad["Bar"].status == "clean"
    assert bad["Bar"].call_mismatch == ["0006 from T:3"]


@needs_ndisasm
def test_call_target_corroborates_a_boundary_label():
    m = _mod(CALLER)
    pl = _by(rtlalign.place(m, _call(0, 4) + RET + NOP + MOV_AH_0F + INT_10 + RET, {}, 0, 10))
    assert (pl["Bar"].status, pl["Bar"].candidates) == ("boundary", (4, 5))
    assert (pl["Bar"].call_target, pl["Bar"].call_mismatch) == ([4], [])
    # a target outside the label's possible range is a gate failure, not corroboration
    pl = _by(rtlalign.place(m, _call(0, 9) + RET + NOP + MOV_AH_0F + INT_10 + RET, {}, 0, 10))
    assert (pl["Bar"].call_target, pl["Bar"].call_mismatch) == ([], ["0009 from T:3"])


@needs_ndisasm
def test_two_anchors_on_one_instruction_raise():
    m = _mod("Foo:\nAlias:\n\tMOV\tAH,0FH\n\tRET\n")
    with pytest.raises(rtlalign.AlignError, match="same source instruction"):
        rtlalign.place(m, MOV_AH_0F + RET, {"FOO": 0, "ALIAS": 0}, 0, 3)


@needs_ndisasm
def test_routine_evidence_is_bounded_per_routine():
    # each routine is aligned alone: Bar's extra code is not charged to Foo, and vice versa
    m = _mod(TWO)
    code = MOV_AH_0F + RET + MOV_AH_0F + MOV_AH_0F + INT_10 + NOP + RET
    pl = rtlalign.place(m, code, {}, 0, len(code))
    assert rtlalign.routine_evidence(m, code, pl, "Foo", len(code)) == "code 0000-0003 (next label); no difference"
    assert rtlalign.routine_evidence(m, code, pl, "Bar", len(code)) == (
        "code 0003-000b (end); :7 MOV -> MOV MOV (split); after :8 extra NOP")


def test_disasm_requires_ndisasm(monkeypatch):
    monkeypatch.setattr(rtlalign.shutil, "which", lambda name: None)
    with pytest.raises(rtlalign.AlignError, match="ndisasm"):
        rtlalign.disasm(RET)


@needs_ndisasm
def test_crt_segment_and_asm_start():
    # MZ header of 2 paragraphs; image: 0x10 bytes of main code, then CRT at linear 0x10
    crt = NOP + NOP + MOV_AH_0F + bytes([0xCB]) + MOV_AH_0F + RET
    hdr = bytearray(32)
    hdr[0:2] = b"MZ"
    hdr[8:10] = (2).to_bytes(2, "little")
    exe = bytes(hdr) + bytes(16) + crt
    m = TpMap([Segment(0x00, 0x0F, "PROG", "CODE"), Segment(0x10, 0x10 + len(crt) - 1, "CRT", "CODE")],
              [NameRow("1001:0002", "@init", "Crt", "tpmap")], "PROG")
    start, code = rtlalign.crt_segment(exe, m)
    assert (start, code) == (0x10, crt)
    assert rtlalign.asm_start(m, start, code) == 5


# --- real (Borland) inputs ---------------------------------------------------------------

def _probe(slug):
    d = BUILD / slug / "PROBEUNI"
    rtl = ROOT / "local/round1" / ("rtl01" if slug == "701" else "rtl00")
    return d, rtl


def _have(slug):
    d, rtl = _probe(slug)
    return all((d / f).exists() for f in ("PROBEUNI.EXE", "PROBEUNI.MAP", "NAMES.csv")) \
        and (rtl / "CRT.ASM").exists()


def _align(slug):
    d, rtl = _probe(slug)
    return rtlalign.align_crt((d / "PROBEUNI.EXE").read_bytes(),
                              (d / "PROBEUNI.MAP").read_bytes().decode("latin-1"),
                              read_names(d / "NAMES.csv"),
                              (rtl / "CRT.ASM").read_bytes().decode("latin-1"))


@pytest.mark.parametrize("slug", ["70", "701"])
def test_crt_alignment_70_and_701(slug):
    if not _have(slug):
        pytest.skip("Borland input absent")
    r = _align(slug)
    assert r.asm_start == 0x3B
    pl = [p for p in r.placements if p.kind != "local"]
    assert len(pl) == 39
    assert len(r.anchors) == 20
    by = _by(pl)
    assert all(by[n].offset == off for n, off in r.anchor_names.items())
    assert r.agreement == (20, 20)
    assert not r.disagree and not r.gate
    assert sum(p.status == "clean" for p in pl) == 39


@pytest.mark.parametrize("slug,start", [("60-1990", 0x2E), ("60-1991", 0x2E), ("55", 0x30)])
def test_crt_alignment_6x_and_55(slug, start):
    if not _have(slug):
        pytest.skip("Borland input absent")
    r = _align(slug)
    assert r.asm_start == start
    pl = _by(p for p in r.placements if p.kind != "local")
    assert len(pl) == 39
    assert len(r.anchors) == 20
    assert all(pl[n].offset == off for n, off in r.anchor_names.items())
    assert not r.disagree and not r.gate
    # unanchored: TextMode is `boundary` (BreakCheck's tail differs), its map offset in range
    assert r.agreement == (19, 20) and r.free_boundary == ["TextMode"]
    # the span before TextMode ends in one replaced terminal instruction (BreakCheck: 7.x
    # jumps, 6.0 issues an INT): the explained tail leaves the span trusted
    assert sum(p.status == "clean" for p in pl.values()) == 32
    assert {n for n, p in pl.items() if p.status == "start"} == {
        "Initialize", "BreakCheck", "Delay", "WriteString", "DirectWrite"}
    assert {n for n, p in pl.items() if p.status == "unplaced"} == {"DelayLoop"}
    assert {n for n, p in pl.items() if p.status == "boundary"} == {"CrtInit"}
    # CrtInit's real entry is the first candidate, as TextMode's call says
    lo, hi = pl["CrtInit"].candidates
    assert pl["CrtInit"].call_target == [lo] and hi - lo == 3
    assert len(pl["DelayLoop"].call_target) == 1
    if slug.startswith("60-"):
        ev = pl["Delay"].evidence
        assert all(f":{n} " in ev for n in (443, 444, 448, 450)), ev


def test_tpalign_cli_70(tmp_path):
    if not _have("70"):
        pytest.skip("Borland input absent")
    d, rtl = _probe("70")
    out = tmp_path / "70-Crt.csv"
    r = subprocess.run([str(SCRIPT), "--slug", "70", "--unit", "Crt", "--exe", str(d / "PROBEUNI.EXE"),
                        "--map", str(d / "PROBEUNI.MAP"), "--names", str(d / "NAMES.csv"),
                        "--rtl", str(rtl), "--out", str(out)],
                       capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip().splitlines()[-1] == (
        "TPALIGN 70 Crt: 39 labels, anchors 20, clean 39, start 0, unplaced 0, data 0, boundary 0")
    rows = out.read_text().splitlines()
    assert rows[0] == ("unit,block,label,kind,line,offset,full_link,status,equal,total,prev_anchor,"
                       "next_anchor,candidates,call_target,call_mismatch,evidence")
    assert len(rows) == 40
    assert all(r.split(",")[6] == "0000:" + r.split(",")[5] for r in rows[1:])


def test_tpalign_usage_exit_2():
    r = subprocess.run([str(SCRIPT), "--slug", "70"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 2
    r = subprocess.run([str(SCRIPT), "--help"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and "tpalign" in r.stdout


# --- reading code as the source spells it (8087 emulator form, prefixes, skip bytes) -------

def test_fpkey_and_src_key():
    assert rtlalign.fpkey("FNSTSW") == "FSTSW" and rtlalign.fpkey("FNOP") == "FNOP"
    assert rtlalign.src_key("FDIV", "") == "FDIVP"
    assert rtlalign.src_key("FDIV", "ST,ST(1)") == "FDIV"
    assert rtlalign.src_key("FNINIT", "") == "FINIT"


@needs_ndisasm
def test_disasm_reads_the_emulator_form_as_8087():
    code = (bytes([0xCD, 0x37, 0xE3])                    # INT 37h E3: WAIT; FINIT (ESC DB)
            + bytes([0xCD, 0x35, 0x06, 0x00, 0x00])      # INT 35h: FLD dword [0] (ESC D9)
            + bytes([0xCD, 0x3D])                        # INT 3Dh: FWAIT
            + bytes([0xCD, 0x3C, 0x9B, 0x2E, 0x00, 0x00])  # INT 3Ch, bits 10 = CS: FLD tword [cs:0]
            + bytes([0xCD, 0x3A, 0xF9])                  # INT 3Ah F9: FDIVP st1
            + RET)
    d = rtlalign.disasm(code)
    assert [(i.offset, i.length, i.mnemonic) for i in d] == [
        (0, 3, "FINIT"), (3, 5, "FLD"), (8, 2, "WAIT"), (10, 6, "FLD"), (16, 3, "FDIVP"), (19, 1, "RET")]
    assert "cs:" in d[3].operands
    # a genuine INT 21h is left alone
    assert [i.mnemonic for i in rtlalign.disasm(bytes([0xCD, 0x21]))] == ["INT"]


@needs_ndisasm
def test_wait_before_a_non_fpu_instruction_is_two_instructions():
    d = rtlalign.disasm(bytes([0x9B, 0xA0, 0x06, 0x00]) + RET)
    assert [(i.offset, i.length, i.mnemonic) for i in d] == [(0, 1, "WAIT"), (1, 3, "MOV"), (4, 1, "RET")]


@needs_ndisasm
def test_operandless_fdiv_aligns_with_the_popping_form():
    m = _mod("Foo:\n\tFDIV\n\tRET\n")
    pl = _by(rtlalign.place(m, bytes([0xCD, 0x3A, 0xF9]) + RET, {}, 0, 4))
    assert (pl["Foo"].status, pl["Foo"].equal, pl["Foo"].total) == ("clean", 2, 2)


@needs_ndisasm
def test_bare_segment_prefix_is_one_instruction():
    assert [i.mnemonic for i in rtlalign.disasm(bytes([0x2E, 0xAC]))] == ["SEGCS"]
    m = _mod("Foo:\n\tSEGCS\tLODSB\n\tRET\n")
    pl = _by(rtlalign.place(m, bytes([0x2E, 0xAC]) + RET, {}, 0, 3))
    assert (pl["Foo"].status, pl["Foo"].equal, pl["Foo"].total) == ("clean", 2, 2)


SKIP = ("\tPUBLIC\tFooC,Foo\nFooC:\n\tDB\t0BAH\t\t;MOV DX,imm\n"
        "Foo:\n\tMOV\tAH,0FH\n\tINT\t10H\n\tRET\n")


@needs_ndisasm
def test_skip_byte_entry_is_proven_on_the_code():
    m = _mod(SKIP)
    assert [lab.skipbyte for lab in m.labels] == [True, False]
    code = bytes([0xBA]) + MOV_AH_0F + INT_10 + RET   # the opcode swallows Foo's MOV
    for anchors in ({}, {"FOOC": 0}, {"FOO": 1}, {"FOOC": 0, "FOO": 1}):
        pl = _by(rtlalign.place(m, code, anchors, 0, len(code)))
        assert (pl["FooC"].status, pl["FooC"].offset) == ("clean", 0), anchors
        assert (pl["Foo"].status, pl["Foo"].offset, pl["Foo"].equal) == ("clean", 1, 3), anchors


@needs_ndisasm
def test_skip_byte_with_another_opcode_is_not_matched():
    # MOV BX,imm: the same mnemonic, but not the DB's opcode byte: neither label is placed
    m = _mod(SKIP)
    code = bytes([0xBB]) + MOV_AH_0F + INT_10 + RET
    pl = _by(rtlalign.place(m, code, {}, 0, len(code)))
    assert (pl["FooC"].status, pl["Foo"].status) == ("unplaced", "unplaced")
    # swallowing an instruction of another mnemonic: not proven either
    m = _mod(SKIP.replace("MOV\tAH,0FH", "PUSH\tAX\n\tPUSH\tAX"))
    code = bytes([0xBA, 0x50, 0x50]) + INT_10 + RET
    pl = _by(rtlalign.place(m, code, {}, 0, len(code)))
    assert pl["FooC"].status == "unplaced"


# --- System ------------------------------------------------------------------------------

AAA = ("CODE\tSEGMENT\tBYTE PUBLIC\n\tPUBLIC\tFoo,Bar\n"
       "Foo:\n\tMOV\tAH,0FH\n\tCALL\tHelp\n\tRET\n"
       "Help:\n\tMOV\tAH,0FH\n\tINT\t10H\n\tRET\n"
       "Bar:\n\tMOV\tAH,0FH\n\tRET\nCODE\tENDS\n\tEND\n")
AAA_CODE = MOV_AH_0F + _call(2, 6) + RET + MOV_AH_0F + INT_10 + RET + MOV_AH_0F + RET   # Bar at 0xb, 14 bytes
BBB = "CODE\tSEGMENT\tBYTE PUBLIC\n\tPUBLIC\tBaz\nBaz:\n\tRET\nCODE\tENDS\n\tEND\n"


def _omf_pubdef(names: dict[str, int]) -> bytes:
    body = bytes([0, 1]) + b"".join(bytes([len(n)]) + n.encode() + off.to_bytes(2, "little") + b"\0"
                                    for n, off in names.items())
    rec = bytes([0x90]) + (len(body) + 1).to_bytes(2, "little") + body + b"\0"
    return rec + bytes([0x8A, 2, 0, 0, 0])


@pytest.fixture
def rtl(tmp_path):
    (tmp_path / "AAA.ASM").write_text(AAA)
    (tmp_path / "BBB.ASM").write_text(BBB)
    (tmp_path / "DDD.OBJ").write_bytes(_omf_pubdef({"QUUX": 0}))
    return tmp_path


def _unit(*blocks, entries):
    bl = [Block(i, len(c), c, []) for i, c in enumerate(blocks)]
    return SystemUnit("TPUQ", bl, [Entry(k, b, o) for k, (b, o) in enumerate(entries, 1)])


def test_block_modules_by_public_names(rtl):
    u = _unit(AAA_CODE, RET, RET, RET, entries=[(0, 0), (0, 11), (1, 0), (3, 0), (2, 0)])
    named = {1: "Foo", 2: "Bar", 3: "Baz", 4: "Quux"}
    mods, why = rtlalign.block_modules(u, named, rtl, ["AAA", "BBB", "CCC", "DDD", "EEE"])
    assert mods == {0: "AAA", 1: "BBB"}
    assert why == {2: "no named entry", 3: "OBJ only: DDD"}


def test_block_with_names_in_two_modules_is_unmapped(rtl):
    u = _unit(AAA_CODE, RET, entries=[(0, 0), (0, 11), (1, 0)])
    mods, why = rtlalign.block_modules(u, {1: "Foo", 2: "Baz", 3: "Baz"}, rtl, ["AAA", "BBB", "CCC"])
    assert mods == {1: "BBB"}
    assert why == {0: "names in several modules: AAA, BBB"}
    # a name that no module declares PUBLIC leaves the block unmapped too
    mods, why = rtlalign.block_modules(u, {1: "Foo", 2: "Nope", 3: "Baz"}, rtl, ["AAA", "BBB", "CCC"])
    assert 0 not in mods and why[0] == "missing from every module: NOPE"


@needs_ndisasm
def test_content_map_maps_a_block_with_no_named_entry(rtl):
    """--content-map (TP 5.0 round): a block with no named entry and 2+ entry offsets maps to
    the one free ASM module that puts a PUBLIC label on every entry offset; off by default."""
    u = _unit(AAA_CODE, RET, entries=[(0, 0), (0, 11), (1, 0)])
    named = {3: "Baz"}
    mods, why = rtlalign.block_modules(u, named, rtl, ["AAA", "BBB", "CCC"])
    assert mods == {1: "BBB"} and why == {0: "no named entry"}
    ev: dict = {}
    mods, why = rtlalign.block_modules(u, named, rtl, ["AAA", "BBB", "CCC"], True, ev)
    assert mods == {0: "AAA", 1: "BBB"} and why == {}
    assert ev == {0: "content fit: 0000 Foo, 000b Bar"}
    pl = rtlalign.system_placements(u, named, mods, rtl)
    got = {p.label: (p.status, p.entry, p.offset) for p in pl if p.block == 0}
    assert got["Foo"] == ("entry", 1, 0) and got["Bar"] == ("entry", 2, 11), got
    assert got["Help"][0] == "clean" and got["Help"][2] == 6, got


@needs_ndisasm
def test_content_map_refuses_weak_or_ambiguous_fits(rtl):
    # one entry offset only: never mapped by content
    # (link lists longer than the block list: the 7.x link-position check stays out)
    u = _unit(AAA_CODE, entries=[(0, 0)])
    assert rtlalign.block_modules(u, {}, rtl, ["AAA", "CCC"], True)[0] == {}
    # a module already mapped by name is not free
    u = _unit(AAA_CODE, AAA_CODE, entries=[(0, 0), (0, 11), (1, 0), (1, 11)])
    mods, why = rtlalign.block_modules(u, {1: "Foo"}, rtl, ["AAA", "BBB", "CCC"], True)
    assert mods == {0: "AAA"} and why == {1: "no named entry"}
    # two blocks fitting the same module: neither is mapped
    mods, why = rtlalign.block_modules(u, {}, rtl, ["AAA", "BBB", "CCC"], True)
    assert mods == {} and why == {0: "no named entry", 1: "no named entry"}
    # an entry offset no PUBLIC label lands on (Help at 6 is not PUBLIC): no fit
    u = _unit(AAA_CODE, entries=[(0, 0), (0, 6)])
    assert rtlalign.block_modules(u, {}, rtl, ["AAA", "CCC"], True)[0] == {}


def test_7x_block_modules_must_equal_link_order(rtl):
    # one block per linked module (7.x): block b must be the b-th module
    u = _unit(AAA_CODE, RET, entries=[(0, 0), (1, 0)])
    assert rtlalign.block_modules(u, {1: "Foo", 2: "Baz"}, rtl, ["AAA", "BBB"])[0] == {0: "AAA", 1: "BBB"}
    with pytest.raises(rtlalign.AlignError, match="link position 1"):
        rtlalign.block_modules(u, {1: "Foo", 2: "Baz"}, rtl, ["BBB", "AAA"])


def test_named_entries_from_a_names_csv(tmp_path):
    u = _unit(AAA_CODE, RET, entries=[(0, 0), (0, 11), (1, 0), (1, 0)])
    p = tmp_path / "names.csv"
    p.write_text("address,name,unit,source\n0000:000b,Bar,System,hand\n0000:000e,Baz,System,tpmap\n"
                 "1000:0000,Other,Crt,tpmap\n")
    assert rtlalign.named_entries("60-1990", u, tmp_path, p, None) == {2: "Bar", 3: "Baz", 4: "Baz"}
    p.write_text("address,name,unit,source\n0000:0001,Bar,System,hand\n")
    with pytest.raises(rtlalign.AlignError, match="no entry"):
        rtlalign.named_entries("60-1990", u, tmp_path, p, None)


@needs_ndisasm
def test_label_on_unnamed_entry_offset_is_entry(rtl):
    u = _unit(AAA_CODE, entries=[(0, 0), (0, 6), (0, 11)])
    pl = _by(rtlalign.system_placements(u, {1: "Foo", 3: "Bar"}, {0: "AAA"}, rtl))
    assert (pl["Help"].status, pl["Help"].offset, pl["Help"].entry, pl["Help"].block) == ("entry", 6, 2, 0)
    csv_row = rtlalign.system_csv([pl["Help"]], [0]).splitlines()[1].split(",")
    assert csv_row[3] == "entry:2"
    # without the unnamed entry the label is a plain clean placement
    u = _unit(AAA_CODE, entries=[(0, 0), (0, 11)])
    pl = _by(rtlalign.system_placements(u, {1: "Foo", 2: "Bar"}, {0: "AAA"}, rtl))
    assert (pl["Help"].status, pl["Help"].offset, pl["Help"].entry) == ("clean", 6, None)


@needs_ndisasm
def test_label_named_like_an_entry_is_an_anchor_not_a_row(rtl):
    u = _unit(AAA_CODE, entries=[(0, 0), (0, 11)])
    gate: list[str] = []
    pl = rtlalign.system_placements(u, {1: "FOO", 2: "Bar"}, {0: "AAA"}, rtl, gate)
    assert [p.label for p in pl] == ["Help"]          # Foo and Bar name entries: not rows
    assert (pl[0].prev_anchor, pl[0].next_anchor) == ("Foo", "Bar")
    assert gate == []


@needs_ndisasm
def test_full_link_column(rtl):
    u = _unit(RET + RET + RET, AAA_CODE, entries=[(1, 0), (1, 11)])
    pl = rtlalign.system_placements(u, {1: "Foo", 2: "Bar"}, {1: "AAA"}, rtl)
    row = rtlalign.system_csv(pl, rtlalign.block_starts(u)).splitlines()[1].split(",")
    assert row[:8] == ["System", "1", "Help", "internal", "7", "0006", "0000:0009", "clean"]


@needs_ndisasm
def test_system_gate_reports_a_late_anchor_and_a_call_miss(rtl):
    # Bar's entry offset sits on a NOP the source does not have: its own MOV aligns one later
    code = MOV_AH_0F + _call(2, 6) + RET + MOV_AH_0F + INT_10 + RET + NOP + MOV_AH_0F + RET
    gate: list[str] = []
    rtlalign.system_placements(_unit(code, entries=[(0, 0), (0, 11)]), {1: "Foo", 2: "Bar"},
                               {0: "AAA"}, rtl, gate)
    assert gate == ["anchor: block 0 AAA: Bar at 000b aligns at 000c"]
    # Foo's CALL Help lands on Help's INT instead of its entry
    code = MOV_AH_0F + _call(2, 8) + RET + MOV_AH_0F + INT_10 + RET + MOV_AH_0F + RET
    gate = []
    rtlalign.system_placements(_unit(code, entries=[(0, 0), (0, 11)]), {1: "Foo", 2: "Bar"},
                               {0: "AAA"}, rtl, gate)
    assert gate == ["call gate: block 0 AAA Help: 0008 from AAA:5"]


# --- System, real (Borland) inputs -----------------------------------------------------------

def _sys_inputs(slug):
    rtl = ROOT / "local/round1" / ("rtl01" if slug == "701" else "rtl00")
    tpl = ROOT / "local/tp" / slug / "TURBO.TPL"
    names = None if slug in ("70", "701") else ROOT / "reports" / f"names-{slug}.csv"
    hand = ROOT / "inputs/hand-names-7x.csv" if slug in ("70", "701") else None
    return rtl, tpl, names, hand


def _sys_have(slug):
    rtl, tpl, names, hand = _sys_inputs(slug)
    return shutil.which("ndisasm") is not None and tpl.exists() \
        and (rtl / "SYSTEM.PAS").exists() and (names or hand).exists()


@functools.lru_cache(maxsize=None)
def _sys(slug):
    rtl, tpl, names, hand = _sys_inputs(slug)
    unit = read_system_unit(tpl.read_bytes())
    named = rtlalign.named_entries(slug, unit, rtl, names, hand)
    linked = rtlnames.link_modules((rtl / "SYSTEM.PAS").read_bytes().decode("latin-1"), {"MSDOS"})
    mods, why = rtlalign.block_modules(unit, named, rtl, linked)
    gate: list[str] = []
    pl = rtlalign.system_placements(unit, named, mods, rtl, gate)
    return unit, mods, why, pl, gate


ALL = ["70", "701", "60-1990", "60-1991", "55"]


@pytest.mark.parametrize("slug", ALL)
def test_system_blocks_mapped(slug):
    if not _sys_have(slug):
        pytest.skip("Borland input absent")
    unit, mods, why, _, _ = _sys(slug)
    if slug in ("70", "701"):
        assert len(unit.blocks) == 47 and len(mods) == 45
        assert why == {5: "OBJ only: EM86", 6: "OBJ only: EM87"}
    elif slug == "55":
        assert len(unit.blocks) == 39 and len(mods) == 33
        assert why == {4: "no named entry", 19: "no named entry", 20: "no named entry",
                       22: "no named entry", 36: "OBJ only: EM86", 37: "OBJ only: EM87"}
    else:
        assert len(unit.blocks) == 39 and len(mods) == 37
        assert why == {15: "OBJ only: EM86", 16: "OBJ only: EM87"}


@pytest.mark.parametrize("slug,addrs", [
    ("60-1990", ("0000:078c", "0000:07bc", "0000:07e1", "0000:0801")),
    ("60-1991", ("0000:078e", "0000:07be", "0000:07e3", "0000:0803")),
    ("55", ("0000:201c", "0000:204c", "0000:2071", "0000:2091"))])
def test_tctl_file_routines_6x_and_55(slug, addrs):
    if not _sys_have(slug):
        pytest.skip("Borland input absent")
    _, _, _, pl, _ = _sys(slug)
    starts = rtlalign.block_starts(_sys(slug)[0])
    by = _by(p for p in pl if p.block is not None and _sys(slug)[1][p.block] == "TCTL")
    for name, a in zip(("FileRead", "FileWrite", "FileWrDev", "FileClose"), addrs):
        p = by[name]
        assert (p.status, f"0000:{starts[p.block] + p.offset:04x}") == ("clean", a), name


def test_open_gap_entries_55():
    if not _sys_have("55"):
        pytest.skip("Borland input absent")
    _, _, _, pl, _ = _sys("55")
    by = _by(pl)
    assert {n: (by[n].status, by[n].entry) for n in ("PrintString", "Terminate", "RSin", "RLn", "RArcTan")} == {
        "PrintString": ("entry", 155), "Terminate": ("entry", 156), "RSin": ("entry", 126),
        "RLn": ("entry", 128), "RArcTan": ("entry", 130)}
    assert sum(p.status == "entry" for p in pl) == 14


@pytest.mark.parametrize("slug,clean", [("70", 55), ("701", 57)])
def test_system_7x_every_code_label_clean(slug, clean):
    # the RTL source is 7.x's own: every non-data label must align cleanly, gate silent
    if not _sys_have(slug):
        pytest.skip("Borland input absent")
    _, _, _, pl, gate = _sys(slug)
    assert gate == []
    assert sum(p.status == "clean" for p in pl) == clean
    assert {p.status for p in pl} == {"clean", "data"}


@pytest.mark.parametrize("slug", ["60-1990", "60-1991", "55"])
def test_system_gate_6x_and_55(slug):
    # real version differences, pinned: 6.0/5.5 ZBitMask and Int2Str start differently from
    # the BP7 source; 6.0's TGPC (rewritten for BP7) has a matched CALL that is not InOutProc
    if not _sys_have(slug):
        pytest.skip("Borland input absent")
    seth, dint = (6, 12) if slug == "55" else (20, 26)
    blk = ({"TCTL": 18, "LONG": 3, "STRH": 5, "FCTL": 27, "FDIR": 29} if slug == "55" else
           {"TCTL": 4, "LONG": 18, "STRH": 19, "FCTL": 32, "FDIR": 34})
    want = {f"anchor: block {seth} SETH: ZBitMask at 00ae aligns at 00b4",
            f"anchor: block {dint} DINT: Int2Str at 0000 aligns at 0015"}
    # entries whose own first instruction aligns nowhere (8087/386/PChar differences)
    for mod, lab, off in (("LONG", "LongMul", "0004"), ("LONG", "LongDiv", "001f"),
                          ("LONG", "LongShr", "008d"), ("LONG", "LongShl", "0099"),
                          ("STRH", "SPos", "00b9"), ("TCTL", "AssignText", "0000"),
                          ("FCTL", "AssignFile", "0000"), ("FDIR", "RenameFile", "0017")):
        want.add(f"anchor: block {blk[mod]} {mod}: {lab} at {off} has no aligned instruction")
    if slug != "55":
        want.add("call gate: block 5 TGPC InOutProc: 0073 from TGPC:86")
    assert set(_sys(slug)[4]) == want and len(_sys(slug)[4]) == len(want)


def _pl(label, block, status, prev=""):
    return rtlalign.Placement(label, 1, "internal", 0, status, 1, 1, prev, "", block=block)


def test_apply_quarantine_covers_listed_modules_only():
    pl = [_pl("A", 0, "clean"), _pl("B", 1, "start"), _pl("C", 2, "clean")]
    mods = {0: "TGPC", 1: "SETH", 2: "MAIN"}
    gate = ["call gate: block 0 TGPC A: 0073 from TGPC:86",
            "anchor: block 1 SETH: Z at 00ae aligns at 00b4"]
    quar = {("60-1990", "TGPC", ""): "rewritten", ("55", "TGPC", ""): "other slug"}
    unc, stale = rtlalign.apply_quarantine("60-1990", pl, mods, gate, quar)
    assert unc == [gate[1]] and stale == []
    assert [(p.status, p.grade) for p in pl] == [("quarantined", "clean"), ("start", ""), ("clean", "")]
    assert pl[0].quarantine == "rewritten; " + gate[0]
    # a listed key of this slug that covers no failure is stale
    unc, stale = rtlalign.apply_quarantine("60-1990", [_pl("C", 2, "clean")], mods, [],
                                           {("60-1990", "MAIN", ""): "x"})
    assert unc == [] and stale == ["60-1990,MAIN,: covers no gate failure"]


def test_span_quarantine_covers_only_its_anchor_span():
    # rows of block 0: X and Y after anchor P, Z after anchor Q
    pl = [_pl("X", 0, "clean", "P"), _pl("Y", 0, "start", "P"), _pl("Z", 0, "clean", "Q")]
    mods = {0: "LONG"}
    gate = ["anchor: block 0 LONG: P at 0004 has no aligned instruction",
            "data: block 0 LONG span Q: data before LONG:9 at 0010-0012 differs from the source's literal values"]
    unc, stale = rtlalign.apply_quarantine("55", pl, mods, gate, {("55", "LONG", "P"): "386 path"})
    assert unc == [gate[1]] and stale == []
    assert [p.status for p in pl] == ["quarantined", "quarantined", "clean"]
    # a call-gate failure lies in its target label's span
    pl = [_pl("X", 0, "clean", "P"), _pl("Z", 0, "clean", "Q")]
    unc, stale = rtlalign.apply_quarantine(
        "55", pl, mods, ["call gate: block 0 LONG Z: 0020 from LONG:3"],
        {("55", "LONG", "Q"): "q", ("55", "LONG", "P"): "p"})
    assert unc == [] and stale == ["55,LONG,P: covers no gate failure"]
    assert [p.status for p in pl] == ["clean", "quarantined"]


def test_read_quarantine_rejects_duplicates(tmp_path):
    p = tmp_path / "q.csv"
    p.write_text("slug,module,anchor,reason\n55,SETH,,a\n55,seth,,b\n")
    with pytest.raises(rtlalign.AlignError, match="twice"):
        rtlalign.read_quarantine(p)
    p.write_text("slug,module,reason\n")
    with pytest.raises(rtlalign.AlignError, match="header"):
        rtlalign.read_quarantine(p)


def test_committed_quarantine_file_reads():
    q = rtlalign.read_quarantine(ROOT / "inputs/align-quarantine.csv")
    mods = {(s, m, "") for s in ("60-1990", "60-1991") for m in ("TGPC", "SETH", "DINT")} \
        | {("55", "SETH", ""), ("55", "DINT", "")}
    spans = {(s, m, a.upper()) for s in ("60-1990", "60-1991", "55") for m, a in (
        ("LONG", "LongMul"), ("LONG", "LongDiv"), ("LONG", "LongShr"), ("LONG", "LongShl"),
        ("STRH", "SPos"), ("TCTL", "AssignText"), ("FCTL", "AssignFile"), ("FDIR", "RenameFile"))}
    # 5.0 (TP 5.0 round, Task 4): the failures measured with the carried and reviewed hand
    # names, all on blocks masked-identical to 5.5's; 5.0's STRH block differs from 5.5's and
    # SPos does not fail there
    mods |= {("50", "SETH", ""), ("50", "DINT", "")}
    spans |= {("50", m, a.upper()) for m, a in (
        ("LONG", "LongMul"), ("LONG", "LongDiv"), ("LONG", "LongShr"), ("LONG", "LongShl"),
        ("FCTL", "AssignFile"), ("TCTL", "AssignText"), ("FDIR", "RenameFile"))}
    assert set(q) == mods | spans


def _cli(slug, out, quarantine):
    rtl, tpl, names, hand = _sys_inputs(slug)
    src = (["--names-csv", str(names)] if names else
           ["--syspas", str(rtl / "SYSTEM.PAS"), "--rtl-names", str(hand), "--rtl-version", slug])
    return subprocess.run([str(SCRIPT), "--slug", slug, "--unit", "System", "--tpl", str(tpl),
                           "--rtl", str(rtl), *src, "--out", str(out), "--quarantine", str(quarantine)],
                          capture_output=True, text=True, timeout=300)


def test_tpalign_system_cli(tmp_path):
    if not _sys_have("60-1990"):
        pytest.skip("Borland input absent")
    out = tmp_path / "s.csv"
    # covered: the committed quarantine covers every 6.0 failure, TGPC's rows are quarantined
    r = _cli("60-1990", out, ROOT / "inputs/align-quarantine.csv")
    assert r.returncode == 0, r.stderr
    assert "covered by quarantine: call gate: block 5 TGPC" in r.stdout
    assert r.stdout.strip().splitlines()[-1] == (
        "TPALIGN 60-1990 System: 37/39 blocks mapped, 112 labels, clean 54, start 4, unplaced 7, "
        "data 41, entry 0, boundary 0, quarantined 6")
    rows = list(csv.DictReader(out.open()))
    assert len(rows) == 112
    q = {r["label"]: r["grade"] for r in rows if r["status"] == "quarantined"}
    assert q == {"ReadText": "entry", "WriteBlanks": "entry", "WriteBuffer": "unplaced",
                 "ReadEnd": "start", "InOutProc": "boundary", "FlushProc": "unplaced"}
    assert {r["label"]: r["kind"] for r in rows if r["grade"] == "entry"} == {
        "ReadText": "entry:151", "WriteBlanks": "entry:153"}
    assert all(r["quarantine"].startswith("BP7 rewrote TGPC") for r in rows if r["status"] == "quarantined")
    # uncovered: without the TGPC rows the call-gate failure fails the run
    qf = tmp_path / "q.csv"
    lines = (ROOT / "inputs/align-quarantine.csv").read_text().splitlines()
    qf.write_text("\n".join(x for x in lines if not x.startswith("60-1990,TGPC,")) + "\n")
    r = _cli("60-1990", out, qf)
    assert r.returncode == 1 and "tpalign: call gate: block 5 TGPC" in r.stderr
    assert "quarantined 0" in r.stdout
    r = subprocess.run([str(SCRIPT), "--slug", "70", "--unit", "System", "--rtl", str(_sys_inputs("70")[0]),
                        "--out", str(out)], capture_output=True, text=True, timeout=60)
    assert r.returncode == 2   # no --tpl


def test_tpalign_stale_quarantine_row_fails(tmp_path):
    if not _sys_have("70"):
        pytest.skip("Borland input absent")
    qf = tmp_path / "q.csv"
    qf.write_text("slug,module,anchor,reason\n70,MAIN,,nothing fails here\n")
    r = _cli("70", tmp_path / "s.csv", qf)
    assert r.returncode == 1 and "stale quarantine row 70,MAIN" in r.stderr
    # --rtl-version must be the slug
    rtl, tpl, _, hand = _sys_inputs("70")
    r = subprocess.run([str(SCRIPT), "--slug", "70", "--unit", "System", "--tpl", str(tpl), "--rtl", str(rtl),
                        "--rtl-names", str(hand), "--rtl-version", "701", "--out", str(tmp_path / "s.csv")],
                       capture_output=True, text=True, timeout=60)
    assert r.returncode == 2
    r = _cli("70", tmp_path / "s.csv", ROOT / "inputs/align-quarantine.csv")
    assert r.returncode == 0, r.stderr


@needs_ndisasm
def test_anchor_whose_instruction_aligns_nowhere_is_a_gate_failure(rtl):
    # Bar's entry holds a NOP and a RET only: its MOV aligns nowhere
    code = MOV_AH_0F + _call(2, 6) + RET + MOV_AH_0F + INT_10 + RET + NOP + RET
    gate: list[str] = []
    rtlalign.system_placements(_unit(code, entries=[(0, 0), (0, 11)]), {1: "Foo", 2: "Bar"},
                               {0: "AAA"}, rtl, gate)
    assert gate == ["anchor: block 0 AAA: Bar at 000b has no aligned instruction"]


PROBE = "Foo:\n\tMOV\tAH,0FH\n\tRET\nTab\tDB\t1,2\nBar:\n\tRET\nBaz:\n\tRET\n"


@needs_ndisasm
def test_literal_data_must_equal_the_code_bytes():
    # Tab DB 1,2 / Bar: RET, Baz anchored at 6. The two bytes where the size puts Tab are not
    # 1,2: the range is not cut and a data failure is reported; Bar is not clean at 5
    m = _mod(PROBE)
    assert m.data_values == {2: bytes([1, 2])}
    code = MOV_AH_0F + RET + bytes([7, 8]) + RET + RET
    fails: list = []
    pl = _by(rtlalign.place(m, code, {"BAZ": 6}, 0, len(code), frozenset(), fails))
    assert not (pl["Bar"].status == "clean" and pl["Bar"].offset == 5)
    assert fails == [("", "data before T:7 at 0003-0005 differs from the source's literal values")]
    # the literal bytes in place: still only boundary without a reference, clean with one
    code = MOV_AH_0F + RET + bytes([1, 2]) + RET + RET
    fails = []
    pl = _by(rtlalign.place(m, code, {"BAZ": 6}, 0, len(code), frozenset(), fails))
    assert (pl["Bar"].status, pl["Bar"].candidates, fails) == ("boundary", (3, 5), [])
    pl = _by(rtlalign.place(m, code, {"BAZ": 6}, 0, len(code), {5}))
    assert (pl["Bar"].status, pl["Bar"].offset) == ("clean", 5)


@needs_ndisasm
def test_non_literal_data_needs_an_independent_reference():
    m = _mod(PROBE.replace("DB\t1,2", "DW\tSomeLabel"))
    assert m.data_before == {2: 2} and m.data_values == {2: None}
    code = MOV_AH_0F + RET + bytes([7, 8]) + RET + RET
    pl = _by(rtlalign.place(m, code, {"BAZ": 6}, 0, len(code)))
    assert (pl["Bar"].status, pl["Bar"].offset, pl["Bar"].candidates) == ("boundary", None, (3, 5))
    # a TPU entry at Bar's offset confirms it
    pl = _by(rtlalign.place(m, code, {"BAZ": 6}, 0, len(code), {5}))
    assert (pl["Bar"].status, pl["Bar"].offset) == ("clean", 5)
    # so does a direct call to it elsewhere in the code
    m2 = _mod(PROBE.replace("DB\t1,2", "DW\tSomeLabel").replace("Baz:\n\tRET", "Baz:\n\tCALL\tBar\n\tRET"))
    code2 = MOV_AH_0F + RET + bytes([7, 8]) + RET + _call(6, 5) + RET
    pl = _by(rtlalign.place(m2, code2, {"BAZ": 6}, 0, len(code2)))
    assert (pl["Bar"].status, pl["Bar"].offset) == ("clean", 5)


@needs_ndisasm
def test_undeclared_data_bytes_do_not_give_a_clean_placement():
    # fix round 2 reproducer: the code's table is 3 bytes, the source declares 2 (which
    # match); the undeclared C3 would read as Bar's RET at 5, leaving the real RET at 6
    # unmatched before the anchor Baz. Bar's true entry is 6: it must not come out clean at 5
    m = _mod("Foo:\n\tMOV\tAH,0FH\n\tRET\nTab\tDB\t1,2\nBar:\n\tRET\nBaz:\n\tRET\n")
    code = bytes([0xB4, 0x0F, 0xC3, 0x01, 0x02, 0xC3, 0xC3, 0xC3])
    fails: list = []
    pl = _by(rtlalign.place(m, code, {"BAZ": 7}, 0, len(code), frozenset(), fails))
    assert not (pl["Bar"].status == "clean" and pl["Bar"].offset == 5)
    assert pl["Bar"].status == "boundary" and pl["Bar"].candidates[0] <= 6 <= pl["Bar"].candidates[1]
    assert fails == []


@needs_ndisasm
def test_unmatched_code_before_the_next_anchor_untrusts_the_span():
    # an extra NOP between Bar's last match and the anchor Baz: Foo and Bar are boundary
    m = _mod("Foo:\n\tMOV\tAH,0FH\n\tRET\nBar:\n\tRET\nBaz:\n\tRET\n")
    code = MOV_AH_0F + RET + RET + NOP + RET
    pl = _by(rtlalign.place(m, code, {"BAZ": 5}, 0, len(code)))
    assert (pl["Foo"].status, pl["Bar"].status) == ("boundary", "boundary")
    assert pl["Bar"].candidates == (3, 4)
    # without the extra code both are clean
    code = MOV_AH_0F + RET + RET + RET
    pl = _by(rtlalign.place(m, code, {"BAZ": 4}, 0, len(code)))
    assert (pl["Foo"].status, pl["Bar"].status) == ("clean", "clean")


@needs_ndisasm
def test_data_that_ends_a_span_is_stepped_over():
    # a literal table right before the next anchor is resynchronised, not unexplained code
    m = _mod("Foo:\n\tMOV\tAH,0FH\n\tRET\nBar:\n\tRET\nTab\tDB\t1,2,3\nBaz:\n\tRET\n")
    code = MOV_AH_0F + RET + RET + bytes([1, 2, 3]) + RET
    pl = _by(rtlalign.place(m, code, {"BAZ": 7}, 0, len(code)))
    assert (pl["Foo"].status, pl["Bar"].status, pl["Bar"].offset) == ("clean", "clean", 3)


@needs_ndisasm
def test_under_declared_data_at_a_span_end_is_not_clean():
    # Task 3 review leftover (probe 3): the source declares a 2-byte table before the anchor
    # Baz, the code has 3 bytes there (the third, C3, would read as a RET). The extra byte is
    # unexplained code at the span's end, so Foo is not trusted
    m = _mod("Foo:\n\tMOV\tAH,0FH\n\tJMP\tFoo\nTab\tDB\t1,2\nBaz:\n\tRET\n")
    code = bytes([0xB4, 0x0F, 0xEB, 0xFC, 0x01, 0x02, 0xC3, 0xC3])
    pl = _by(rtlalign.place(m, code, {"BAZ": 7}, 0, len(code)))
    assert pl["Foo"].status == "boundary"


TAIL ="Foo:\n\tMOV\tAH,0FH\n\tRET\nBar:\n\tMOV\tAH,0FH\n\tJMP\tFoo\nBaz:\n\tRET\n"
INT_21 = bytes([0xCD, 0x21])


@needs_ndisasm
def test_replaced_terminal_jump_keeps_the_span_clean():
    # Bar's final JMP is an INT in the code: one terminal against one control transfer, each
    # last on its side of the span: the tail is explained
    m = _mod(TAIL)
    code = MOV_AH_0F + RET + MOV_AH_0F + INT_21 + RET
    pl = _by(rtlalign.place(m, code, {"BAZ": 7}, 0, len(code)))
    assert (pl["Foo"].status, pl["Bar"].status, pl["Bar"].offset) == ("clean", "start", 3)


@needs_ndisasm
def test_two_unmatched_code_instructions_in_the_tail_stay_boundary():
    m = _mod(TAIL)
    code = MOV_AH_0F + RET + MOV_AH_0F + INT_21 + NOP + RET
    pl = _by(rtlalign.place(m, code, {"BAZ": 8}, 0, len(code)))
    assert (pl["Foo"].status, pl["Bar"].status) == ("boundary", "boundary")


@needs_ndisasm
def test_tail_without_unmatched_source_stays_boundary():
    # 0 unmatched source instructions against 1 unmatched code instruction (the reproducer's
    # shape, with a terminal RET in the code)
    m = _mod("Foo:\n\tMOV\tAH,0FH\n\tRET\nBar:\n\tRET\nBaz:\n\tRET\n")
    code = MOV_AH_0F + RET + RET + RET + RET
    pl = _by(rtlalign.place(m, code, {"BAZ": 5}, 0, len(code)))
    assert pl["Bar"].status == "boundary"


# --- a module linked inside another module's block (file-routines work) ---------------------

III = ("CODE\tSEGMENT\tBYTE PUBLIC\n\tPUBLIC\tIns\n"
       "Ins:\n\tMOV\tAH,0FH\n\tCALL\tSub\n\tRET\n"
       "Sub:\n\tINT\t10H\n\tRET\nCODE\tENDS\n\tEND\n")
# AAA's Foo (0000-0005), then III's code (0006-000e), then AAA's Help (000f) and Bar (0014);
# Foo's CALL goes to Ins (0006), so the insert start is a call target
INS_CODE = (MOV_AH_0F + _call(2, 0x06) + RET
            + MOV_AH_0F + _call(8, 0x0C) + RET + INT_10 + RET
            + MOV_AH_0F + INT_10 + RET + MOV_AH_0F + RET)


@needs_ndisasm
def test_insert_placements_align_the_inserted_module_alone(rtl):
    (rtl / "III.ASM").write_text(III)
    u = _unit(INS_CODE, entries=[(0, 0), (0, 0x14)])
    # AAA's own placement of Help (in the real 6.0 TCTL block FileRead is clean; here the
    # aligner would call Help boundary, so the placement is given)
    pl = [rtlalign.Placement("Help", 7, "internal", 0x0F, "clean", 3, 3, "Foo", "Bar", block=0)]
    ins = rtlalign.Insert("60-1990", "AAA", "III", 0x06, "Help", "why")
    gate: list[str] = []
    b, end, ipl = rtlalign.insert_placements(u, {0: "AAA"}, pl, ins, rtl, gate)
    assert (b, end, gate) == (0, 0x0F, [])
    assert [(p.label, p.offset, p.status, p.block, p.module) for p in ipl] == [
        ("Ins", 0x06, "clean", 0, "III"), ("Sub", 0x0C, "clean", 0, "III")]
    text = rtlalign.insert_csv(ipl, [0])
    assert text.splitlines()[0].endswith(",grade,quarantine,module")
    assert text.splitlines()[1].startswith("System,0,Ins,public,3,0006,0000:0006,clean,")
    assert text.splitlines()[1].endswith(",III")
    # the code before the insert must end in a near return; `before` must be placed
    with pytest.raises(rtlalign.AlignError, match="near return"):
        rtlalign.insert_placements(u, {0: "AAA"}, pl, rtlalign.Insert("s", "AAA", "III", 0x07,
                                                                      "Help", "w"), rtl)
    # the start must be an entry the code shows: here Foo calls Help, nothing reaches 0006
    u2 = _unit(MOV_AH_0F + _call(2, 0x0F) + INS_CODE[5:], entries=[(0, 0), (0, 0x14)])
    with pytest.raises(rtlalign.AlignError, match="neither a near call target"):
        rtlalign.insert_placements(u2, {0: "AAA"}, pl, ins, rtl)
    # a stored far-pointer offset counts: Foo stores 0008 with CS (mov word [di],0008h /
    # mov [di+2],cs / ret) instead of calling, and III follows at 0008
    u3 = _unit(bytes([0xC7, 0x05, 0x08, 0x00, 0x8C, 0x4D, 0x02, 0xC3])
               + MOV_AH_0F + _call(0x0A, 0x0E) + RET + INT_10 + RET
               + MOV_AH_0F + INT_10 + RET + MOV_AH_0F + RET, entries=[(0, 0), (0, 0x16)])
    pl3 = [rtlalign.Placement("Help", 7, "internal", 0x11, "clean", 3, 3, "Foo", "Bar", block=0)]
    _, end3, ipl3 = rtlalign.insert_placements(
        u3, {0: "AAA"}, pl3, rtlalign.Insert("s", "AAA", "III", 0x08, "Help", "w"), rtl)
    assert end3 == 0x11 and [(p.label, p.offset) for p in ipl3] == [("Ins", 0x08), ("Sub", 0x0E)]
    with pytest.raises(rtlalign.AlignError, match="not placed"):
        rtlalign.insert_placements(u, {0: "AAA"}, pl, rtlalign.Insert("s", "AAA", "III", 0x06,
                                                                      "Bar", "w"), rtl)


def test_read_inserts(tmp_path):
    p = tmp_path / "ins.csv"
    p.write_text("slug,into,module,start,before,reason\n60-1990,tctl,tfio,0117,FileRead,why\n")
    assert rtlalign.read_inserts(p) == [
        rtlalign.Insert("60-1990", "TCTL", "TFIO", 0x117, "FileRead", "why")]
    p.write_text("slug,into,module,start,before,reason\n60-1990,TCTL,TFIO,x117,FileRead,why\n")
    with pytest.raises(rtlalign.AlignError, match="hex"):
        rtlalign.read_inserts(p)
    p.write_text("slug,into,module,start,before,reason\n60-1990,TCTL,TFIO,0117,FileRead,\n")
    with pytest.raises(rtlalign.AlignError, match="expected"):
        rtlalign.read_inserts(p)


@pytest.mark.parametrize("slug,start,end,addrs", [
    ("60-1990", 0x117, 0x1F3, ("0000:06b0", "0000:0732")),
    ("60-1991", 0x117, 0x1F3, ("0000:06b2", "0000:0734")),
    ("55", 0x115, 0x1F1, ("0000:1f40", "0000:1fc2"))])
def test_tfio_inserted_in_the_tctl_block(slug, start, end, addrs):
    if not _sys_have(slug):
        pytest.skip("Borland input absent")
    unit, mods, _, pl, _ = _sys(slug)
    rtl = _sys_inputs(slug)[0]
    ins = [i for i in rtlalign.read_inserts(ROOT / "inputs/align-inserts.csv") if i.slug == slug]
    assert [(i.into, i.module, i.start, i.before) for i in ins] == [("TCTL", "TFIO", start, "FileRead")]
    gate: list[str] = []
    b, e, ipl = rtlalign.insert_placements(unit, mods, pl, ins[0], rtl, gate)
    starts = rtlalign.block_starts(unit)
    assert (mods[b], e, gate) == ("TCTL", end, [])
    got = {p.label: (p.status, f"0000:{starts[b] + p.offset:04x}") for p in ipl}
    assert got == {"FileOpen": ("start", addrs[0]), "FileAppend": ("clean", addrs[1])}


# --- --content-map on the real releases (TP 5.0 round) -------------------------------------

_CM_SLUGS = ("50", "55", "60-1990", "60-1991")
_CM_RTL = ROOT / "local" / "round1" / "rtl00"


def _cm_inputs(slug):
    tpl = ROOT / "local" / "tp" / slug / "TURBO.TPL"
    if not tpl.exists() or not (_CM_RTL / "SYSTEM.PAS").exists() or shutil.which("ndisasm") is None:
        pytest.skip("Borland input or ndisasm absent")
    unit = read_system_unit(tpl.read_bytes())
    named = rtlalign.named_entries(slug, unit, _CM_RTL,
                                   ROOT / "reports" / f"names-{slug}.csv", None)
    linked = rtlnames.link_modules((_CM_RTL / "SYSTEM.PAS").read_bytes().decode("latin-1"),
                                   {"MSDOS"})
    return unit, named, linked


@pytest.mark.parametrize("slug", _CM_SLUGS)
def test_content_map_real_adds_only_50_block_13(slug):
    """--content-map changes one block of the four name-mapped releases: 5.0's block 13
    (DF48, entries 143 and 144 unnamed) -> DF48, Real2Str and Str2Real on the entry offsets."""
    unit, named, linked = _cm_inputs(slug)
    m0, _ = rtlalign.block_modules(unit, named, _CM_RTL, linked)
    ev: dict = {}
    m1, _ = rtlalign.block_modules(unit, named, _CM_RTL, linked, True, ev)
    added = {b: m for b, m in m1.items() if b not in m0}
    assert {b: m1[b] for b in m0} == m0
    if slug == "50":
        assert added == {13: "DF48"} and ev == {13: "content fit: 0000 Real2Str, 0183 Str2Real"}
    else:
        assert added == {} and ev == {}


@pytest.mark.parametrize("slug", _CM_SLUGS)
def test_content_map_never_maps_a_wrong_module(slug):
    """The measurement behind content_modules, on the production path: hide the names of one
    name-mapped block at a time and run block_modules(..., content=True); the block is either
    left unmapped or mapped to its own module, never to another. 5.0 and 5.5 block 21 (TSTR,
    whose content also fits TCHR) stays unmapped: ambiguous over all linked modules."""
    unit, named, linked = _cm_inputs(slug)
    mods, _ = rtlalign.block_modules(unit, named, _CM_RTL, linked)
    own = 0
    for b, m in sorted(mods.items()):
        hidden = {k: n for k, n in named.items()
                  if not any(e.index == k and e.block == b for e in unit.entries)}
        got, _ = rtlalign.block_modules(unit, hidden, _CM_RTL, linked, True)
        assert got.get(b) in (None, m), (slug, b, m, got.get(b))
        if got.get(b) == m:
            own += 1
        if slug in ("50", "55") and b == 21:
            assert m == "TSTR" and b not in got, (slug, got.get(b))
    assert own >= 12, own
