import csv
import shutil
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from tpfidb.names import NameRow, read_names
from tpfidb.syspas import External, parse_externals
from tpfidb.tpu import Block, Entry, SystemUnit, read_system_unit
from tpfidb.tpnames import (NORETURN_NAMES, EntryRow, PlacementError, SeedRow,
                            canonical_names, entry_addresses, ghidra_segment, place_blocks,
                            seed_rows, system_rows)

needs_ndisasm = pytest.mark.skipif(shutil.which("ndisasm") is None, reason="host ndisasm absent")

ROOT = Path(__file__).parent.parent
SCRIPT = ROOT / "scripts" / "tpnames"
TP60, TP70 = ROOT / "local" / "tp" / "60-1990", ROOT / "local" / "tp" / "70"
WORK60, WORK70 = ROOT / "local" / "round1" / "work60", ROOT / "local" / "round1" / "work70"
SYSPAS = ROOT / "local" / "round1" / "rtl00" / "SYSTEM.PAS"
OVL = ROOT / "local" / "round1" / "ovl"

# Synthetic code blocks (made-up bytes, not Borland's).
A = bytes([0x55, 0x8B, 0xEC, 0x11, 0x22, 0x5D, 0xCB])
B = bytes([0xB8, 0x01, 0x02, 0xC3])
C = bytes([0x90, 0x31, 0xC0, 0x40, 0xCB])


def _unit(blocks, entries=(), fixups=None):
    fixups = fixups or {}
    return SystemUnit(
        signature="TPUQ",
        blocks=[Block(index=i, size=len(code), code=code, fixups=sorted(fixups.get(i, [])))
                for i, code in enumerate(blocks)],
        entries=[Entry(index=k + 1, block=b, offset=o) for k, (b, o) in enumerate(entries)],
    )


def test_place_skips_unlinked_block():
    assert place_blocks(_unit([A, B, C]), A + C) == [(0, 0), (2, len(A))]


def test_place_prefix_block():
    # X is a byte prefix of Y: X matches at 0 but leaves no completable cover; Y alone fills.
    x, y = A[:3], A
    assert place_blocks(_unit([x, y]), y) == [(1, 0)]


def test_place_masks_fixup_bytes():
    linked = bytearray(A)
    linked[3:5] = b"\xAA\xBB"  # the linker patched the word at offset 3
    assert place_blocks(_unit([A, B], fixups={0: [3, 4]}), bytes(linked) + B) == [(0, 0), (1, len(A))]


def test_place_unmasked_difference_is_no_cover():
    linked = bytearray(A)
    linked[3:5] = b"\xAA\xBB"
    with pytest.raises(PlacementError, match="no cover"):
        place_blocks(_unit([A, B], fixups={0: [3]}), bytes(linked) + B)


def test_ambiguous_cover_raises():
    with pytest.raises(PlacementError, match="ambiguous") as ei:
        place_blocks(_unit([A, A]), A)
    assert "[0]" in str(ei.value) and "[1]" in str(ei.value)


def test_no_cover_raises():
    with pytest.raises(PlacementError, match="no cover"):
        place_blocks(_unit([A, B]), A + C)


def test_entry_addresses():
    unit = _unit([A, B, C], entries=[(0, 0), (None, 0xFFFF), (1, 2), (2, 1)])
    assert entry_addresses(unit, [(0, 0), (2, len(A))], "1143") == {1: "1143:0000", 4: "1143:0008"}


def test_syspas_naming():
    unit = _unit([A], entries=[(0, 3)])
    ext = [External(index=1, name="InitTurbo", module="SYS")]
    assert system_rows(unit, [(0, 0)], "1143", ext) == [
        NameRow("1143:0003", "InitTurbo", "System", "syspas")]


def test_system_rows_one_name_per_address():
    # Entries 1 and 3 alias one address (as 7.0's WriteEnd/ReadEnd do): the lowest index wins.
    unit = _unit([A], entries=[(0, 2), (0, 0), (0, 2)])
    ext = [External(1, "Low", "X"), External(2, "Other", "X"), External(3, "High", "X")]
    dropped = []
    assert system_rows(unit, [(0, 0)], "1000", ext, dropped) == [
        NameRow("1000:0002", "Low", "System", "syspas"),
        NameRow("1000:0000", "Other", "System", "syspas")]
    assert dropped == [(3, "High", "Low")]


def test_system_rows_without_externals_is_empty():
    assert system_rows(_unit([A], entries=[(0, 3)]), [(0, 0)], "1143", None) == []


def test_system_rows_only_named_entries():
    unit = _unit([A, B], entries=[(0, 0), (1, 1), (0, 2)])
    ext = [External(1, "First", "X"), External(2, "Second", "X")]
    # entry 2 is in unlinked block 1; entry 3 is past the externals list
    assert system_rows(unit, [(0, 0)], "1000", ext) == [NameRow("1000:0000", "First", "System", "syspas")]


def test_ghidra_segment():
    assert ghidra_segment(0x1400) == "1140"
    with pytest.raises(PlacementError, match="paragraph"):
        ghidra_segment(0x1401)


# A made-up interface file, written for this test.
DEMO_INT = """{ demo unit }
unit Demo;
interface
uses Dos;
const MaxThing = 3; { procedure NotAHeading; }
type
  PWidget = ^TWidget;
  TWidget = object
    constructor Init(X: Integer);
    destructor Done; virtual;
    procedure DrawIt;
  end;
(* function AlsoNotAHeading: Byte; *)
procedure ClrThing;
function GetThingCount(var A: Word;
  B: Byte): Integer;
implementation
procedure HiddenThing;
"""


def test_canonical_names():
    rows = [NameRow("1010:0000", "CLRTHING", "Demo", "tpmap"),
            NameRow("1010:0010", "GETTHINGCOUNT", "Demo", "tpmap"),
            NameRow("1010:0020", "@init", "Demo", "tpmap"),
            NameRow("1010:0030", "HIDDENTHING", "Demo", "tpmap"),
            NameRow("1010:0040", "NOTAHEADING", "Demo", "tpmap"),
            NameRow("1010:0050", "ALSONOTAHEADING", "Demo", "tpmap"),
            NameRow("1010:0060", "TWIDGET.DRAWIT", "Demo", "tpmap"),
            NameRow("1010:0070", "CLRTHING", "Other", "tpmap")]
    counts = {}
    out = canonical_names(rows, {"DEMO": DEMO_INT}, counts)
    assert [r.name for r in out] == ["ClrThing", "GetThingCount", "@init", "HIDDENTHING",
                                     "NOTAHEADING", "ALSONOTAHEADING", "TWidget.DrawIt", "CLRTHING"]
    assert [r.address for r in out] == [r.address for r in rows]
    # @init is never looked up; a unit with no .INT text counts as no match
    assert counts == {"respelled": 3, "unchanged": 0, "no_match": 4, "skipped": 1,
                      "units_respelled": 0}
    assert canonical_names(rows, {"Demo": DEMO_INT}) == out  # unit key is case-insensitive


# Made-up interface file whose unit heading is mixed case, unlike its file stem.
LIST_INT = """{ (* unit Wrong; *) }
unit HistList;
interface
procedure ClearHistory;
"""


def test_canonical_unit_names():
    rows = [NameRow("1010:0000", "CLEARHISTORY", "HISTLIST", "tpmap"),   # 6.0 map
            NameRow("1020:0000", "ClearHistory", "Histlist", "tpmap"),   # another spelling
            NameRow("1030:0000", "@init", "HISTLIST", "tpmap"),
            NameRow("1040:0000", "FOO", "NOINT", "tpmap")]
    counts = {}
    out = canonical_names(rows, {"HISTLIST": LIST_INT}, counts)
    assert [(r.name, r.unit) for r in out] == [("ClearHistory", "HistList"),
                                               ("ClearHistory", "HistList"),
                                               ("@init", "HistList"), ("FOO", "NOINT")]
    assert counts["units_respelled"] == 3 and counts["respelled"] == 1
    assert counts["unchanged"] == 1
    with pytest.raises(ValueError, match="HistList"):
        canonical_names(rows, {"OTHER": LIST_INT})


# --- real files (Borland inputs, never committed) ---------------------------------------

def _run(*args):
    return subprocess.run([sys.executable, "-I", str(SCRIPT), *map(str, args)],
                          capture_output=True, text=True)


def test_cli_usage_exits_2():
    r = _run("--exe", "x")
    assert r.returncode == 2


def _synthetic_inputs(tmp_path, blocks, linked):
    """A made-up TPL, a one-segment-of-System map and an MZ EXE whose System is `linked`."""
    from test_tpu import _tpu
    tpl = tmp_path / "T.TPL"
    tpl.write_bytes(_tpu("TPUQ", name=b"System", blocks=[(b, []) for b in blocks],
                         entries=[(0, 0)]))
    prog = b"\xCB" * 16
    image = prog + linked
    exe = tmp_path / "P.EXE"
    hdr = bytearray(32)
    hdr[0:2] = b"MZ"
    struct.pack_into("<H", hdr, 8, 2)  # 2 header paragraphs
    exe.write_bytes(bytes(hdr) + image)
    stop = len(image) - 1
    mp = tmp_path / "P.MAP"
    mp.write_text(
        "\n Start  Stop   Length Name               Class\n\n"
        f" 00000H 0000FH 00010H P                  CODE\n"
        f" 00010H {stop:05X}H {len(linked):05X}H System             CODE\n\n"
        "  Address         Publics by Value\n\n 0000:0000       Main\n")
    return exe, mp, tpl


def test_cli_ambiguous_exits_1(tmp_path):
    exe, mp, tpl = _synthetic_inputs(tmp_path, [A, A], A)
    r = _run("--exe", exe, "--map", mp, "--tpl", tpl, "--int-dir", tmp_path,
             "--out", tmp_path / "n.csv", "--entries", tmp_path / "e.csv")
    assert r.returncode == 1 and "ambiguous" in r.stderr
    assert "[0]" in r.stderr and "[1]" in r.stderr
    assert not (tmp_path / "n.csv").exists()


def test_cli_unwritable_output_exits_1_leaves_nothing(tmp_path):
    exe, mp, tpl = _synthetic_inputs(tmp_path, [A, B, C], A + C)
    before = set(tmp_path.iterdir())
    r = _run("--exe", exe, "--map", mp, "--tpl", tpl, "--int-dir", tmp_path,
             "--out", tmp_path / "missing" / "n.csv", "--entries", tmp_path / "e.csv")
    assert r.returncode == 1 and r.stderr.startswith("tpnames: "), r.stderr
    assert "Traceback" not in r.stderr
    assert set(tmp_path.iterdir()) == before  # no ENTRIES.csv, no temp files left


def test_cli_synthetic_ok(tmp_path):
    exe, mp, tpl = _synthetic_inputs(tmp_path, [A, B, C], A + C)
    r = _run("--exe", exe, "--map", mp, "--tpl", tpl, "--int-dir", tmp_path,
             "--out", tmp_path / "n.csv", "--entries", tmp_path / "e.csv")
    assert r.returncode == 0, r.stderr
    assert (tmp_path / "e.csv").read_text().splitlines() == [
        "index,address,block,linked_size", "1,1001:0000,0,7"]
    assert r.stdout.splitlines()[-1] == (f"TPNAMES {tmp_path / 'n.csv'}: 0 rows (tpmap 0, "
                                         f"syspas 0), 1 entries placed, 2/3 blocks linked")


def test_cli_rtl_names_report_entries_whose_block_is_not_linked(tmp_path):
    """A reviewed rtl row whose entry sits in a block this EXE does not link gets no name and
    is listed on the `rtl skipped` line (it used to vanish silently)."""
    from test_tpu import _tpu
    exe, mp, tpl = _synthetic_inputs(tmp_path, [A, B, C], A + C)
    tpl.write_bytes(_tpu("TPUQ", name=b"System", blocks=[(b, []) for b in (A, B, C)],
                         entries=[(0, 0), (1, 0), (2, 0)]))   # entry 2 in unlinked block 1
    sp = tmp_path / "SYSTEM.PAS"
    sp.write_text("procedure First; external {MAIN};\n")
    hand = tmp_path / "h.csv"
    hand.write_text("version,index,name,evidence,reviewer\n"
                    "70,2,Second,e,controller+review\n70,3,Third,e,controller+review\n")
    out = tmp_path / "n.csv"
    r = _run("--exe", exe, "--map", mp, "--tpl", tpl, "--int-dir", tmp_path, "--syspas", sp,
             "--rtl-names", hand, "--rtl-version", "70", "--out", out, "--entries", tmp_path / "e.csv")
    assert r.returncode == 0, r.stderr
    assert "rtl skipped (block not linked) 1; 2 Second" in r.stdout.splitlines()
    assert [(x.name, x.source) for x in read_names(out)] == [("First", "syspas"), ("Third", "rtl")]
    assert r.stdout.splitlines()[-1].endswith("syspas 1, rtl 1), 2 entries placed, 2/3 blocks linked")


def _need(*paths):
    if not all(p.exists() for p in paths):
        pytest.skip("Borland input absent")


def _scratch(path):
    return {int(r["entry_index"]): (int(r["block"]), int(r["seg_offset"], 16))
            for r in csv.DictReader(path.open())}


def test_real_tp70_overlap(tmp_path):
    _need(WORK70 / "OVERLAP.EXE", TP70 / "TURBO.TPL", SYSPAS, OVL / "ent70.csv")
    out, ents = tmp_path / "n.csv", tmp_path / "e.csv"
    r = _run("--exe", WORK70 / "OVERLAP.EXE", "--map", WORK70 / "OVERLAP.MAP",
             "--tpl", TP70 / "TURBO.TPL", "--syspas", SYSPAS, "--int-dir", TP70,
             "--out", out, "--entries", ents)
    assert r.returncode == 0, r.stderr
    rows = {r.address: r for r in read_names(out)}
    # Entry 1 (InitTurbo) is block 0 offset 0 at the start of System (map 01400H).
    # 1140:0003 (where Ghidra puts it) is Ghidra's swallow artefact, not the placement.
    assert rows["1140:0000"].name == "InitTurbo"
    entries = {int(e["index"]): e for e in csv.DictReader(ents.open())}
    assert entries[1]["address"] == "1140:0000"
    assert rows[entries[5]["address"]].name == "LongMul"
    # aliases: 59/66 share one address, as do 151-154 (MSDOS {MAIN}); one name each
    assert rows[entries[66]["address"]].name == "WriteEnd"
    assert rows[entries[154]["address"]].name == "LibEntry"
    assert "aliases dropped 4" in r.stdout
    assert all(r.source == "syspas" and r.unit == "System" for r in rows.values())
    # Independent cross-check: the overlap scratch placement, same index base.
    scratch = _scratch(OVL / "ent70.csv")
    assert set(entries) == set(scratch)
    for k, (blk, ofs) in scratch.items():
        assert int(entries[k]["block"]) == blk and entries[k]["address"] == f"1140:{ofs:04x}"
    assert r.stdout.splitlines()[-1].startswith(f"TPNAMES {out}: ")


def test_real_tp60_overlap(tmp_path):
    _need(WORK60 / "OVERLAP.EXE", TP60 / "TURBO.TPL", OVL / "ent60.csv")
    out, ents = tmp_path / "n.csv", tmp_path / "e.csv"
    r = _run("--exe", WORK60 / "OVERLAP.EXE", "--map", WORK60 / "OVERLAP.MAP",
             "--tpl", TP60 / "TURBO.TPL", "--int-dir", TP60, "--out", out, "--entries", ents)
    assert r.returncode == 0, r.stderr
    entries = {int(e["index"]): e for e in csv.DictReader(ents.open())}
    assert len(entries) == 137  # the overlap report's count
    scratch = _scratch(OVL / "ent60.csv")
    assert set(entries) == set(scratch)
    for k, (blk, ofs) in scratch.items():
        assert int(entries[k]["block"]) == blk and entries[k]["address"] == f"1143:{ofs:04x}"
    assert read_names(out) == []  # 6.0 System is named by the tiers
    assert "137 entries placed, 30/39 blocks linked" in r.stdout


def test_real_tp60_hello_canonical(tmp_path):
    _need(WORK60 / "HELLO1.EXE", TP60 / "TURBO.TPL")
    out = tmp_path / "n.csv"
    r = _run("--exe", WORK60 / "HELLO1.EXE", "--map", WORK60 / "HELLO1.MAP",
             "--tpl", TP60 / "TURBO.TPL", "--int-dir", TP60, "--out", out,
             "--entries", tmp_path / "e.csv")
    assert r.returncode == 0, r.stderr
    names = {r.name for r in read_names(out)}
    assert {"ClrScr", "GetDate", "@init"} <= names and "CLRSCR" not in names


def test_real_tpl_place_against_exe_bytes():
    _need(WORK70 / "OVERLAP.EXE", TP70 / "TURBO.TPL")
    unit = read_system_unit((TP70 / "TURBO.TPL").read_bytes())
    exe = (WORK70 / "OVERLAP.EXE").read_bytes()
    image = exe[struct.unpack_from("<H", exe, 8)[0] * 16:]
    seg = image[0x1400:0x378A + 1]
    placement = place_blocks(unit, seg)
    assert placement[0] == (0, 0)
    assert sum(unit.blocks[b].size for b, _ in placement) == len(seg)


# --- seeds -------------------------------------------------------------------------------

def test_seed_rows_cover_every_entry_address_once():
    entries = [EntryRow(3, "1140:0010", 0, 9), EntryRow(1, "1140:0000", 0, 9),
               EntryRow(151, "1140:0004", 0, 9), EntryRow(152, "1140:0004", 0, 9),
               EntryRow(5, "1140:0020", 1, 4)]
    rows = [NameRow("1140:0000", "InitTurbo", "System", "syspas"),
            NameRow("1140:0010", "HaltTurbo", "System", "syspas"),
            NameRow("1140:0004", "LibEntry", "System", "syspas"),
            NameRow("1140:0020", "LongMul", "System", "syspas"),
            # a map public that happens to be spelled like a no-return name: not System
            NameRow("1000:0000", "HaltError", "Prog", "tpmap")]
    assert seed_rows(entries, rows) == [
        SeedRow("1140:0000", 0), SeedRow("1140:0004", 1), SeedRow("1140:0010", 1),
        SeedRow("1140:0020", 0)]


def test_seed_rows_unnamed_entry_is_a_plain_seed():
    # 6.0 without tier names: no System names at all, every placed entry still seeds a start
    entries = [EntryRow(2, "1143:00e9", 0, 30), EntryRow(1, "1143:0000", 0, 30)]
    assert seed_rows(entries, []) == [SeedRow("1143:0000", 0), SeedRow("1143:00e9", 0)]


def test_noreturn_names_are_system_externals():
    _need(SYSPAS)
    names = {x.name for x in parse_externals(SYSPAS.read_bytes().decode("latin-1"), {"MSDOS"})}
    assert NORETURN_NAMES <= names, NORETURN_NAMES - names
    assert {"HaltError", "HaltTurbo"} <= NORETURN_NAMES
    assert not {"InitTurbo", "InOutCheck", "StackCheck", "RangeCheck"} & NORETURN_NAMES


def test_real_tp70_seeds(tmp_path):
    _need(WORK70 / "OVERLAP.EXE", TP70 / "TURBO.TPL", SYSPAS)
    out, ents, seeds = tmp_path / "n.csv", tmp_path / "e.csv", tmp_path / "s.csv"
    r = _run("--exe", WORK70 / "OVERLAP.EXE", "--map", WORK70 / "OVERLAP.MAP",
             "--tpl", TP70 / "TURBO.TPL", "--syspas", SYSPAS, "--int-dir", TP70,
             "--out", out, "--entries", ents, "--seeds", seeds)
    assert r.returncode == 0, r.stderr
    with open(seeds, newline="") as f:
        assert next(csv.reader(f)) == ["address", "noreturn"]
    srows = {row["address"]: row["noreturn"] for row in csv.DictReader(seeds.open())}
    entries = list(csv.DictReader(ents.open()))
    assert set(srows) == {e["address"] for e in entries}
    assert srows["1140:0000"] == "0"  # InitTurbo returns (RETF)
    names = {n.address: n.name for n in read_names(out)}
    flagged = {names[a] for a, v in srows.items() if v == "1"}
    assert flagged == NORETURN_NAMES - {"LibExit", "LibExitProc", "InitTask"}  # aliases of LibEntry
    assert "seeds " in r.stdout


def test_cli_tiers_names_system_and_flags_noreturn_seed(tmp_path):
    """6.0: --tiers (full-link tier names, data/reports/names-60-1990.csv) names System through
    the EXE's own entries; the seeds then carry the no-return flag of a NORETURN_NAMES entry."""
    exe, mp, tpl = _synthetic_inputs(tmp_path, [A, B, C], A + C)
    tiers = tmp_path / "tiers.csv"
    tiers.write_text("address,name,unit,source\n0000:0000,HaltError,System,same-slot\n")
    r = _run("--exe", exe, "--map", mp, "--tpl", tpl, "--int-dir", tmp_path, "--tiers", tiers,
             "--out", tmp_path / "n.csv", "--entries", tmp_path / "e.csv",
             "--seeds", tmp_path / "s.csv")
    assert r.returncode == 0, r.stderr
    assert read_names(tmp_path / "n.csv") == [
        NameRow("1001:0000", "HaltError", "System", "same-slot")]
    assert (tmp_path / "s.csv").read_text().splitlines() == ["address,noreturn", "1001:0000,1"]
    assert "tiers 1)" in r.stdout.splitlines()[-1]


def test_cli_tiers_and_syspas_together_is_usage_error(tmp_path):
    exe, mp, tpl = _synthetic_inputs(tmp_path, [A, B, C], A + C)
    tiers = tmp_path / "tiers.csv"
    tiers.write_text("address,name,unit,source\n")
    r = _run("--exe", exe, "--map", mp, "--tpl", tpl, "--int-dir", tmp_path, "--tiers", tiers,
             "--syspas", tiers, "--out", tmp_path / "n.csv", "--entries", tmp_path / "e.csv")
    assert r.returncode == 2


def test_cli_bad_tier_row_exits_1(tmp_path):
    exe, mp, tpl = _synthetic_inputs(tmp_path, [A, B, C], A + C)
    tiers = tmp_path / "tiers.csv"
    tiers.write_text("address,name,unit,source\n0000:0003,X,System,exact\n")
    r = _run("--exe", exe, "--map", mp, "--tpl", tpl, "--int-dir", tmp_path, "--tiers", tiers,
             "--out", tmp_path / "n.csv", "--entries", tmp_path / "e.csv")
    assert r.returncode == 1 and "0000:0003" in r.stderr
    assert not (tmp_path / "n.csv").exists()


def test_cli_rtl_names_needs_version_and_syspas(tmp_path):
    for extra in (["--rtl-names", "x.csv"], ["--rtl-version", "70"],
                  ["--rtl-names", "x.csv", "--rtl-version", "70"]):
        r = _run("--exe", "a", "--map", "b", "--tpl", "c", "--int-dir", ".", "--out", "o",
                 "--entries", "e", *extra)
        assert r.returncode == 2, (extra, r.stderr)


def test_real_tp70_rtl_names_only_reviewed_rows(tmp_path):
    """Reviewed rows of data/inputs/hand-names-7x.csv name entries > 154 (source rtl); pending
    rows name nothing; an rtl entry on an already named address is dropped."""
    _need(WORK70 / "OVERLAP.EXE", TP70 / "TURBO.TPL", SYSPAS)
    hand = tmp_path / "h.csv"
    hand.write_text("version,index,name,evidence,reviewer\n"
                    "70,157,Terminate,e,controller+review\n70,156,PrintString,e,pending\n"
                    "701,158,NewMemory,e,controller+review\n")
    out, ents = tmp_path / "n.csv", tmp_path / "e.csv"
    r = _run("--exe", WORK70 / "OVERLAP.EXE", "--map", WORK70 / "OVERLAP.MAP",
             "--tpl", TP70 / "TURBO.TPL", "--syspas", SYSPAS, "--int-dir", TP70,
             "--out", out, "--entries", ents, "--rtl-names", hand, "--rtl-version", "70")
    assert r.returncode == 0, r.stderr
    entries = {int(e["index"]): e["address"] for e in csv.DictReader(ents.open())}
    rtl = [x for x in read_names(out) if x.source == "rtl"]
    assert [(x.address, x.name, x.unit) for x in rtl] == [(entries[157], "Terminate", "System")]
    assert ", rtl 1)" in r.stdout.splitlines()[-1]


def test_interface_texts_reads_unit_doc(tmp_path):
    from tpfidb.tpnames import interface_texts
    (tmp_path / "CRT.DOC").write_bytes(b"{ Crt unit }\r\nunit Crt;\r\ninterface\r\n")
    (tmp_path / "HELPME!.DOC").write_bytes(b"Read this first.\r\nNo unit heading here.\r\n")
    (tmp_path / "OTHER.DOC").write_bytes(b"unit Graph;\r\ninterface\r\n")
    (tmp_path / "DOS.INT").write_bytes(b"unit Dos; { from INT }\r\ninterface\r\n")
    (tmp_path / "DOS.DOC").write_bytes(b"unit Dos; { from DOC }\r\ninterface\r\n")
    (tmp_path / "README").write_bytes(b"unit Readme;\r\n")
    got = interface_texts(tmp_path)
    assert sorted(got) == ["CRT", "DOS"]
    assert "unit Crt;" in got["CRT"]
    assert "from INT" in got["DOS"]


def test_interface_texts_int_beats_doc_case_insensitively(tmp_path):
    from tpfidb.tpnames import interface_texts
    (tmp_path / "Dos.int").write_bytes(b"unit Dos; { from INT }\r\n")
    (tmp_path / "DOS.DOC").write_bytes(b"unit Dos; { from DOC }\r\n")
    got = interface_texts(tmp_path)
    assert list(got) == ["Dos"]
    assert "from INT" in got["Dos"]


@pytest.mark.parametrize("slug", [
    pytest.param(s, marks=pytest.mark.skipif(
        not (ROOT / "local" / "tp" / s / "TPC.EXE").is_file(), reason="Borland input absent"))
    for s in ["60-1990", "60-1991", "70", "701"]])
def test_interface_texts_neutral_on_existing_installs(slug):
    """No .DOC in the 6.0/7.x installs has its own unit heading: only the .INT stems."""
    from tpfidb.tpnames import interface_texts
    tp = ROOT / "local" / "tp" / slug
    ints = {p.stem for p in tp.iterdir() if p.is_file() and p.suffix.upper() == ".INT"}
    assert ints
    assert set(interface_texts(tp)) == ints


# --- --rtlsrc -----------------------------------------------------------------------------

SRCHDR = "unit,unit_len,address,name,kind,where,evidence,reviewer\n"
REV = "controller+review"


# Calls for the function-start rule (written for the tests): A2 = CALL 0003 / CALL 0008 /
# RETF (offsets 0, 3, 6), linked before C at 1001:0007, so 0003 and 0008 (C's second
# instruction) are near CALL targets and 0006 is reached only by falling through.
A2 = bytes([0xE8, 0x00, 0x00, 0xE8, 0x02, 0x00, 0xCB])
# Crt code: CALL 0004 / RET / CALL 0000 / RET: 0000 and 0004 are call targets, 0003 is not
CRT_CALLS = bytes([0xE8, 0x01, 0x00, 0xC3, 0xE8, 0xF9, 0xFF, 0xC3])


def _crt_inputs(tmp_path, crt_len=0x10, publics="", a=A2):
    """_synthetic_inputs plus a Crt CODE segment of `crt_len` bytes after System (CRT_CALLS,
    then RETs), and an entry per block (1: block 0 +0, 2: block 2 +0). System is `a`, B, C."""
    from test_tpu import _tpu
    exe, mp, tpl = _synthetic_inputs(tmp_path, [a, B, C], a + C)
    tpl.write_bytes(_tpu("TPUQ", name=b"System", blocks=[(b, []) for b in (a, B, C)],
                         entries=[(0, 0), (2, 0)]))
    sys_len = len(a + C)
    crt0 = 0x10 + ((sys_len + 15) // 16) * 16
    image = b"\xCB" * 16 + a + C
    image += b"\x90" * (crt0 - len(image)) + (CRT_CALLS + b"\xC3" * crt_len)[:crt_len]
    hdr = bytearray(32)
    hdr[0:2] = b"MZ"
    struct.pack_into("<H", hdr, 8, 2)
    exe.write_bytes(bytes(hdr) + image)
    mp.write_text(
        "\n Start  Stop   Length Name               Class\n\n"
        f" 00000H 0000FH 00010H P                  CODE\n"
        f" 00010H {0x10 + sys_len - 1:05X}H {sys_len:05X}H System             CODE\n"
        f" {crt0:05X}H {crt0 + crt_len - 1:05X}H {crt_len:05X}H CRT                CODE\n\n"
        "  Address         Publics by Value\n\n 0000:0000       Main\n" + publics)
    return exe, mp, tpl, crt0


def _rtlsrc_run(tmp_path, exe, mp, tpl, rows, *extra):
    src = tmp_path / "rtl-names.csv"
    src.write_text(SRCHDR + "".join(r + "\n" for r in rows))
    out = tmp_path / "n.csv"
    r = _run("--exe", exe, "--map", mp, "--tpl", tpl, "--int-dir", tmp_path, "--rtlsrc", src,
             "--out", out, "--entries", tmp_path / "e.csv", "--seeds", tmp_path / "s.csv", *extra)
    return r, out


@needs_ndisasm
def test_rtlsrc_system_row_placed_through_block(tmp_path):
    exe, mp, tpl, _ = _crt_inputs(tmp_path)
    # full-link: A 0000-0006, B 0007-000a, C 000b-000f; the EXE links A then C at 1001:0000
    r, out = _rtlsrc_run(tmp_path, exe, mp, tpl, [
        f"System,0010,0000:000c,InC,internal,M.ASM:3,e,{REV}",
        f"System,0010,0000:0003,InA,internal,M.ASM:2,e,{REV}"])
    assert r.returncode == 0, r.stderr
    assert [(x.address, x.name, x.unit, x.source) for x in read_names(out)] == [
        ("1001:0008", "InC", "System", "rtlsrc"), ("1001:0003", "InA", "System", "rtlsrc")]
    assert r.stdout.splitlines()[-1].endswith(
        "syspas 0, rtlsrc 2), 2 entries placed, 2/3 blocks linked")


@needs_ndisasm
def test_rtlsrc_unlinked_block_skipped(tmp_path):
    exe, mp, tpl, _ = _crt_inputs(tmp_path)
    r, out = _rtlsrc_run(tmp_path, exe, mp, tpl, [
        f"System,0010,0000:0008,InB,internal,M.ASM:3,e,{REV}"])
    assert r.returncode == 0, r.stderr
    assert read_names(out) == []
    assert "rtlsrc skipped 1; System.InB (block 1 not linked)" in r.stdout.splitlines()


@needs_ndisasm
def test_rtlsrc_system_unit_len_of_another_tpu_is_error(tmp_path):
    exe, mp, tpl, _ = _crt_inputs(tmp_path)
    r, out = _rtlsrc_run(tmp_path, exe, mp, tpl, [
        f"System,0011,0000:0003,InA,internal,M.ASM:2,e,{REV}"])
    assert r.returncode == 1 and "unit_len" in r.stderr
    assert not out.exists()


@needs_ndisasm
def test_crt_rows_skipped_when_segment_length_differs(tmp_path):
    exe, mp, tpl, crt0 = _crt_inputs(tmp_path, crt_len=0x10)
    seg = f"{0x1000 + crt0 // 16:04x}"
    rows = [f"Crt,0010,0000:0004,CrtOpen,internal,CRT.ASM:5,e,{REV}",
            f"Crt,0010,0000:0000,Break,pas,CRT.PAS:9,e,{REV}"]
    r, out = _rtlsrc_run(tmp_path, exe, mp, tpl, rows)
    assert r.returncode == 0, r.stderr
    assert [(x.address, x.name, x.unit, x.source) for x in read_names(out)] == [
        (f"{seg}:0004", "CrtOpen", "Crt", "rtlsrc"), (f"{seg}:0000", "Break", "Crt", "rtlsrc")]
    exe, mp, tpl, _ = _crt_inputs(tmp_path, crt_len=0x20)
    r, out = _rtlsrc_run(tmp_path, exe, mp, tpl, rows)
    assert r.returncode == 0, r.stderr
    assert read_names(out) == []
    assert ("rtlsrc skipped 2; Crt.CrtOpen (Crt segment is 0020 bytes, the rows are for 0010); "
            "Crt.Break (Crt segment is 0020 bytes, the rows are for 0010)") in r.stdout.splitlines()


@needs_ndisasm
def test_rtlsrc_pending_rows_name_nothing(tmp_path):
    exe, mp, tpl, _ = _crt_inputs(tmp_path)
    r, out = _rtlsrc_run(tmp_path, exe, mp, tpl, [
        "System,0010,0000:0003,InA,internal,M.ASM:2,e,pending",
        "Crt,0010,0000:0004,CrtOpen,internal,CRT.ASM:5,e,pending"])
    assert r.returncode == 0, r.stderr
    assert read_names(out) == []
    assert "rtlsrc skipped 0" in r.stdout.splitlines()
    assert (tmp_path / "s.csv").read_text().splitlines() == [
        "address,noreturn", "1001:0000,0", "1001:0007,0"]


@needs_ndisasm
def test_rtlsrc_same_name_duplicate_dropped(tmp_path):
    exe, mp, tpl, _ = _crt_inputs(tmp_path)
    tiers = tmp_path / "tiers.csv"
    tiers.write_text("address,name,unit,source\n0000:0000,HaltError,System,same-slot\n")
    r, out = _rtlsrc_run(tmp_path, exe, mp, tpl, [
        f"System,0010,0000:0000,HaltError,public,M.ASM:1,e,{REV}"], "--tiers", tiers)
    assert r.returncode == 0, r.stderr
    assert [(x.name, x.source) for x in read_names(out)] == [("HaltError", "same-slot")]
    assert ("rtlsrc skipped 1; System.HaltError (duplicate of the same-slot row at 1001:0000)"
            in r.stdout.splitlines())
    assert r.stdout.splitlines()[-1].endswith("tiers 1, rtlsrc 0), 2 entries placed, 2/3 blocks linked")


@needs_ndisasm
def test_rtlsrc_other_name_on_named_address_is_error(tmp_path):
    exe, mp, tpl, _ = _crt_inputs(tmp_path)
    tiers = tmp_path / "tiers.csv"
    tiers.write_text("address,name,unit,source\n0000:0000,HaltError,System,same-slot\n")
    r, out = _rtlsrc_run(tmp_path, exe, mp, tpl, [
        f"System,0010,0000:0000,Other,internal,M.ASM:1,e,{REV}"], "--tiers", tiers)
    assert r.returncode == 1 and "1001:0000" in r.stderr and "HaltError" in r.stderr
    assert not out.exists()


@needs_ndisasm
def test_rtlsrc_rows_are_seeded_and_report_containing_entry(tmp_path):
    """Call-target rows are named and seeded (a no-return name flags its seed)."""
    exe, mp, tpl, crt0 = _crt_inputs(tmp_path, publics=" 0002:0003       CrtPub\n")
    assert crt0 == 0x20
    seg = f"{0x1000 + crt0 // 16:04x}"
    tiers = tmp_path / "tiers.csv"
    tiers.write_text("address,name,unit,source\n0000:0000,HaltError,System,same-slot\n")
    r, out = _rtlsrc_run(tmp_path, exe, mp, tpl, [
        f"System,0010,0000:0003,RangeError,public,M.ASM:2,e,{REV}",
        f"System,0010,0000:000c,InC,internal,M.ASM:3,e,{REV}",
        f"Crt,0010,0000:0004,CrtOpen,internal,CRT.ASM:5,e,{REV}"], "--tiers", tiers)
    assert r.returncode == 0, r.stderr
    assert (tmp_path / "s.csv").read_text().splitlines() == [
        "address,noreturn", "1001:0000,1", "1001:0003,1", "1001:0007,0",
        "1001:0008,0", f"{seg}:0004,0"]
    assert ("rtlsrc seeds 3; RangeError in HaltError; InC in entry 2; CrtOpen in CrtPub"
            in r.stdout.splitlines())


@needs_ndisasm
def test_rtlsrc_fall_through_row_neither_seeded_nor_named(tmp_path):
    """A row reached only by falling through (no near CALL targets it, no entry there) gets
    no name and no seed; its skip reason says why."""
    exe, mp, tpl, crt0 = _crt_inputs(tmp_path)
    seg = f"{0x1000 + crt0 // 16:04x}"
    r, out = _rtlsrc_run(tmp_path, exe, mp, tpl, [
        f"System,0010,0000:0006,Fall,internal,M.ASM:2,e,{REV}",
        f"Crt,0010,0000:0003,CrtFall,internal,CRT.ASM:5,e,{REV}"])
    assert r.returncode == 0, r.stderr
    assert read_names(out) == []
    assert (tmp_path / "s.csv").read_text().splitlines() == [
        "address,noreturn", "1001:0000,0", "1001:0007,0"]
    assert ("rtlsrc skipped 2; System.Fall (no function start (no call target)); "
            "Crt.CrtFall (no function start (no call target))") in r.stdout.splitlines()
    assert "rtlsrc seeds 0" in r.stdout.splitlines()
    # the same bytes with the row on a CALL target: named and seeded
    r, out = _rtlsrc_run(tmp_path, exe, mp, tpl, [
        f"Crt,0010,0000:0004,CrtOpen,internal,CRT.ASM:5,e,{REV}"])
    assert [(x.address, x.name) for x in read_names(out)] == [(f"{seg}:0004", "CrtOpen")]
    assert f"{seg}:0004,0" in (tmp_path / "s.csv").read_text().splitlines()


@needs_ndisasm
def test_rtlsrc_row_at_entry_named_without_new_seed(tmp_path):
    """A row at a placed entry address (a function start already) is named; it adds no
    rtlsrc seed (the entry's own seed is the only one there)."""
    exe, mp, tpl, _ = _crt_inputs(tmp_path)
    r, out = _rtlsrc_run(tmp_path, exe, mp, tpl, [
        f"System,0010,0000:000b,AtEntry,entry:2,M.ASM:2,e,{REV}"])
    assert r.returncode == 0, r.stderr
    assert [(x.address, x.name, x.source) for x in read_names(out)] == [
        ("1001:0007", "AtEntry", "rtlsrc")]
    assert (tmp_path / "s.csv").read_text().splitlines() == [
        "address,noreturn", "1001:0000,0", "1001:0007,0"]
    assert "rtlsrc seeds 0" in r.stdout.splitlines()


@needs_ndisasm
def test_near_call_targets_spans_and_kinds():
    """Direct near CALLs count; far, indirect calls and jumps do not; decoding restarts at
    each known start, so a data byte before a start cannot hide the call after it."""
    from tpfidb.tpnames import near_call_targets
    code = bytes([0xE8, 0x0A, 0x00,              # 0000 call 000d
                  0x9A, 0x00, 0x00, 0x00, 0x00,  # 0003 call far
                  0xFF, 0xD3,                    # 0008 call bx
                  0xE9, 0x00, 0x00,              # 000a jmp 000d
                  0xC3,                          # 000d ret
                  0xE8,                          # 000e stray byte (data)
                  0xE8, 0x00, 0x00,              # 000f call 0012
                  0xC3])                         # 0012 ret
    assert near_call_targets(code, [0x0F]) == {0x0D, 0x12}


@needs_ndisasm
def test_without_rtlsrc_output_unchanged(tmp_path):
    """A committed-format NAMES/SEEDS pair (6.0 --tiers path) is reproduced byte for byte
    with no --rtlsrc, and also with an all-pending --rtlsrc CSV."""
    exe, mp, tpl, _ = _crt_inputs(tmp_path)
    tiers = tmp_path / "tiers.csv"
    tiers.write_text("address,name,unit,source\n0000:0000,HaltError,System,same-slot\n")
    base = ["--exe", exe, "--map", mp, "--tpl", tpl, "--int-dir", tmp_path, "--tiers", tiers,
            "--entries", tmp_path / "e.csv"]
    r = _run(*base, "--out", tmp_path / "n.csv", "--seeds", tmp_path / "s.csv")
    assert r.returncode == 0, r.stderr
    assert (tmp_path / "n.csv").read_bytes() == (
        b"address,name,unit,source\n1001:0000,HaltError,System,same-slot\n")
    assert (tmp_path / "s.csv").read_bytes() == b"address,noreturn\n1001:0000,1\n1001:0007,0\n"
    assert r.stdout.splitlines()[-1] == (
        f"TPNAMES {tmp_path / 'n.csv'}: 1 rows (tpmap 0, syspas 0, tiers 1), 2 entries placed, "
        f"2/3 blocks linked")
    assert not any(line.startswith("rtlsrc") for line in r.stdout.splitlines())
    src = tmp_path / "p.csv"
    src.write_text(SRCHDR + "System,0010,0000:0003,InA,internal,M.ASM:2,e,pending\n")
    r2 = _run(*base, "--out", tmp_path / "n2.csv", "--seeds", tmp_path / "s2.csv", "--rtlsrc", src)
    assert r2.returncode == 0, r2.stderr
    assert (tmp_path / "n2.csv").read_bytes() == (tmp_path / "n.csv").read_bytes()
    assert (tmp_path / "s2.csv").read_bytes() == (tmp_path / "s.csv").read_bytes()


@needs_ndisasm
def test_rtlsrc_name_at_another_address_is_error(tmp_path):
    exe, mp, tpl, _ = _crt_inputs(tmp_path)
    tiers = tmp_path / "tiers.csv"
    tiers.write_text("address,name,unit,source\n0000:0000,HaltError,System,same-slot\n")
    r, out = _rtlsrc_run(tmp_path, exe, mp, tpl, [
        f"System,0010,0000:0003,HaltError,internal,M.ASM:1,e,{REV}"], "--tiers", tiers)
    assert r.returncode == 1 and "1001:0000 already names it" in r.stderr, r.stderr
    assert not out.exists()
    # one name in two units (System and Crt) is allowed: the guard is per unit
    r, out = _rtlsrc_run(tmp_path, exe, mp, tpl, [
        f"System,0010,0000:0003,Foo,internal,M.ASM:1,e,{REV}",
        f"Crt,0010,0000:0004,Foo,internal,CRT.ASM:5,e,{REV}"])
    assert r.returncode == 0, r.stderr   # another unit: fine
    assert [x.name for x in read_names(out)] == ["Foo", "Foo"]


# --- stored-offset targets ------------------------------------------------------------------
# Bytes hand-assembled for the tests: MOV r16,imm16 = B8+r iw; MOV r/m16,imm16 = C7 /0 iw;
# MOV r/m16,r16 = 89 /r; MOV r/m16,CS = 8C /1; STOSW = AB; Jcc short = 7x cb.

def _w(v):
    return bytes([v & 0xFF, v >> 8])


@needs_ndisasm
def test_stored_far_targets_direct_register_and_stosw_forms():
    from tpfidb.tpnames import stored_far_targets
    code = (bytes([0xC7, 0x45, 0x10]) + _w(0x0040)      # 0000 mov word [di+10h],0040h
            + bytes([0x8C, 0x4D, 0x12])                  # 0005 mov [di+12h],cs   -> 0040
            + bytes([0xB8]) + _w(0x0041)                 # 0008 mov ax,0041h
            + bytes([0x74, 0x03])                        # 000b jz 0010
            + bytes([0xB8]) + _w(0x0042)                 # 000d mov ax,0042h
            + bytes([0x89, 0x45, 0x14])                  # 0010 mov [di+14h],ax  (0041 or 0042)
            + bytes([0x8C, 0x4D, 0x16])                  # 0013 mov [di+16h],cs
            + bytes([0xB8]) + _w(0x0043)                 # 0016 mov ax,0043h
            + bytes([0xAB, 0x8C, 0xC8, 0xAB])            # 0019 stosw / mov ax,cs / stosw -> 0043
            + bytes([0xC3]) * 0x80)                      # 001d ret (the targets lie in the segment)
    assert stored_far_targets(code, [], 0x100) == {0x40, 0x41, 0x42, 0x43}


@needs_ndisasm
def test_stored_far_targets_segment_half_must_be_this_segment():
    """A relocated SEG immediate counts only when it is this segment's own paragraph; a data
    offset paired with another segment (or none), a value passed in a register and a value a
    CALL may have changed are not stored targets."""
    from tpfidb.tpnames import stored_far_targets
    code = (bytes([0xB8]) + _w(0x0040)                   # 0000 mov ax,0040h
            + bytes([0xBA]) + _w(0x0123)                 # 0003 mov dx,SEG (reloc at 0004)
            + bytes([0x89, 0x05, 0x89, 0x55, 0x02])      # 0006 mov [di],ax / mov [di+2],dx
            + bytes([0xC3]) * 0x80)                      # 000b ret
    assert stored_far_targets(code, [], 0x123, {0x0004}) == {0x40}
    assert stored_far_targets(code, [], 0x200, {0x0004}) == set()    # SEG of another segment
    assert stored_far_targets(code, [], 0x123, set()) == set()       # a plain number, not SEG
    other = (bytes([0xBA]) + _w(0x0050) + bytes([0xB4, 0x25, 0xCD, 0x21])  # mov dx / mov ah / int 21h
             + bytes([0xB8]) + _w(0x0060) + bytes([0xE8, 0x00, 0x00])     # mov ax / call next
             + bytes([0x89, 0x05, 0x8C, 0x4D, 0x02])                      # mov [di],ax / [di+2],cs
             + bytes([0xC7, 0x45, 0x04]) + _w(0x0070)                     # mov word [di+4],0070h
             + bytes([0x8C, 0x5D, 0x06])                                  # mov [di+6],ds
             + bytes([0xC3]) * 0x80)
    assert stored_far_targets(other, [], 0x100) == set()
    # a target outside the segment is never returned
    assert stored_far_targets(code[:12], [], 0x123, {0x0004}) == set()


def test_offset_operands_reads_the_source(tmp_path):
    from tpfidb.rtlsrc import offset_operands
    (tmp_path / "M.ASM").write_text(
        "CODE\tSEGMENT\tBYTE PUBLIC\nFoo:\n\tMOV\tAX,OFFSET Bar\n"
        "\tMOV\tWORD PTR [DI],OFFSET CS:Baz\n@@1:\tMOV\tBX,OFFSET @@1\nBar:\n\tRET\n"
        "Baz:\n\tRET\nCODE\tENDS\n\tEND\n")
    (tmp_path / "SE.ASM").write_text("\tMOV\tAX,OFFSET Ignored\n")
    assert offset_operands(tmp_path) == {"BAR": ["M.ASM:3"], "BAZ": ["M.ASM:4"]}


# System block A (7 bytes): mov ax,0008h / stosw / mov ax,cs / stosw: a far pointer to C's
# second instruction (EXE 1001:0008, full-link 0000:000c), stored to memory with CS
A_STORE = bytes([0xB8, 0x08, 0x00, 0xAB, 0x8C, 0xC8, 0xAB])
# the same constant loaded but never stored as a far pointer: mov ax,0008h / push ax / nops
A_CONST = bytes([0xB8, 0x08, 0x00, 0x50, 0x90, 0x90, 0x90])


def _offset_src(tmp_path, name):
    d = tmp_path / "rtl"
    d.mkdir(exist_ok=True)
    (d / "T.ASM").write_text(f"CODE\tSEGMENT\tBYTE PUBLIC\n\tMOV\tAX,OFFSET {name}\n"
                             "CODE\tENDS\n\tEND\n")
    return d


@needs_ndisasm
def test_rtlsrc_stored_offset_row_is_seeded(tmp_path):
    exe, mp, tpl, _ = _crt_inputs(tmp_path, a=A_STORE)
    row = [f"System,0010,0000:000c,InC,internal,M.ASM:3,e,{REV}"]
    r, out = _rtlsrc_run(tmp_path, exe, mp, tpl, row, "--offset-src", _offset_src(tmp_path, "InC"))
    assert r.returncode == 0, r.stderr
    assert [(x.address, x.name, x.source) for x in read_names(out)] == [
        ("1001:0008", "InC", "rtlsrc")]
    assert (tmp_path / "s.csv").read_text().splitlines() == [
        "address,noreturn", "1001:0000,0", "1001:0007,0", "1001:0008,0"]
    assert "rtlsrc seeds 1; InC in entry 2 [stored offset]" in r.stdout.splitlines()
    # without --offset-src the rule is off
    r, out = _rtlsrc_run(tmp_path, exe, mp, tpl, row)
    assert read_names(out) == []
    assert "rtlsrc skipped 1; System.InC (no function start (no call target))" in r.stdout.splitlines()
    # the source never takes the OFFSET of this label: skipped, with its own reason
    r, out = _rtlsrc_run(tmp_path, exe, mp, tpl, row, "--offset-src", _offset_src(tmp_path, "Other"))
    assert read_names(out) == []
    assert ("rtlsrc skipped 1; System.InC (stored offset, but the RTL source takes no OFFSET "
            "of it)") in r.stdout.splitlines()


@needs_ndisasm
def test_rtlsrc_coincidental_constant_is_not_a_stored_offset(tmp_path):
    """A reviewed mid-routine row whose address equals an immediate that is not stored as a
    far pointer stays unseeded, even though the source takes the label's OFFSET."""
    exe, mp, tpl, _ = _crt_inputs(tmp_path, a=A_CONST)
    r, out = _rtlsrc_run(tmp_path, exe, mp, tpl,
                         [f"System,0010,0000:000c,InC,internal,M.ASM:3,e,{REV}"],
                         "--offset-src", _offset_src(tmp_path, "InC"))
    assert r.returncode == 0, r.stderr
    assert read_names(out) == []
    assert (tmp_path / "s.csv").read_text().splitlines() == [
        "address,noreturn", "1001:0000,0", "1001:0007,0"]


def test_offset_src_needs_rtlsrc(tmp_path):
    exe, mp, tpl = _synthetic_inputs(tmp_path, [A, B, C], A + C)
    r = _run("--exe", exe, "--map", mp, "--tpl", tpl, "--int-dir", tmp_path, "--offset-src",
             tmp_path, "--out", tmp_path / "n.csv", "--entries", tmp_path / "e.csv")
    assert r.returncode == 2 and "--offset-src needs --rtlsrc" in r.stderr


@needs_ndisasm
@pytest.mark.parametrize("between", [
    bytes([0xE8, 0x00, 0x00]),          # call (next): may change any register
    bytes([0xCD, 0x21]),                # int 21h: may change any register
    bytes([0x2E, 0xFF, 0x1E, 0x00, 0x00])])  # call far [cs:0000]
def test_stored_far_targets_register_clobbered_between_load_and_store(between):
    from tpfidb.tpnames import stored_far_targets
    store = bytes([0x89, 0x45, 0x10, 0x8C, 0x4D, 0x12])   # mov [di+10h],ax / mov [di+12h],cs
    load = bytes([0xB8]) + _w(0x0040)                      # mov ax,0040h
    pad = bytes([0xC3]) * 0x80
    assert stored_far_targets(load + store + pad, [], 0x100) == {0x40}
    assert stored_far_targets(load + between + store + pad, [], 0x100) == set()


@needs_ndisasm
@pytest.mark.parametrize("between", [
    bytes([0x66, 0xB8]) + _w(0x1234) + _w(0),   # mov eax,1234h
    bytes([0x66, 0x40]),                       # inc eax
    bytes([0x66, 0x31, 0xC0])])                # xor eax,eax
def test_stored_far_targets_32bit_write_forgets_16bit_register(between):
    """A write to EAX (66h prefix) forgets AX, as ApplyTpPrototypes' TpFlow does (gp())."""
    from tpfidb.tpnames import stored_far_targets
    store = bytes([0x89, 0x45, 0x10, 0x8C, 0x4D, 0x12])   # mov [di+10h],ax / mov [di+12h],cs
    load = bytes([0xB8]) + _w(0x0040)                      # mov ax,0040h
    pad = bytes([0xC3]) * 0x80
    assert stored_far_targets(load + store + pad, [], 0x100) == {0x40}
    assert stored_far_targets(load + between + store + pad, [], 0x100) == set()


@needs_ndisasm
def test_stored_far_targets_32bit_register_store_carries_no_offset():
    """`mov [di+10h],eax` stores no known offset: its last two bytes are not an immediate."""
    from tpfidb.tpnames import stored_far_targets
    store = bytes([0x66, 0x89, 0x45, 0x10, 0x8C, 0x4D, 0x12])  # mov [di+10h],eax / ...,cs
    assert stored_far_targets(store + bytes([0xC3]) * 0x1100, [], 0x100) == set()


@needs_ndisasm
def test_setvec_32bit_write_forgets_dx():
    from tpfidb.tpnames import setvec_targets
    head = bytes([0x0E, 0x1F]) + bytes([0xBA]) + _w(0x0140)
    tail = bytes([0xB8]) + _w(0x2524) + bytes([0xCD, 0x21]) + bytes([0xC3]) * 0x180
    assert setvec_targets(head + tail, [], 0x100) == {0x24: {0x140}}
    assert setvec_targets(head + bytes([0x66, 0x42]) + tail, [], 0x100) == {}   # inc edx


@needs_ndisasm
def test_stored_far_targets_stosw_pair_gap():
    """Two STOSWs pair only when the one instruction between them leaves this segment in AX;
    an unrelated instruction there (AX still the offset), or two instructions, is no pair."""
    from tpfidb.tpnames import stored_far_targets
    load, stos, pad = bytes([0xB8]) + _w(0x0040), bytes([0xAB]), bytes([0xC3]) * 0x80
    mov_ax_cs, inc_bx, nop = bytes([0x8C, 0xC8]), bytes([0x43]), bytes([0x90])
    assert stored_far_targets(load + stos + mov_ax_cs + stos + pad, [], 0x100) == {0x40}
    assert stored_far_targets(load + stos + nop + stos + pad, [], 0x100) == set()
    assert stored_far_targets(load + stos + inc_bx + stos + pad, [], 0x100) == set()
    assert stored_far_targets(load + stos + inc_bx + mov_ax_cs + stos + pad, [], 0x100) == set()


# --- set-vector targets and ordered stored targets ------------------------------------------
# PUSH CS = 0E; POP DS = 1F; MOV DX,imm16 = BA iw; MOV AX,imm16 = B8 iw; MOV AH,imm8 = B4 ib;
# MOV AL,imm8 = B0 ib; MOV AX,BX = 89 D8; MOV AX,CS = 8C C8; MOV DS,AX = 8E D8; INT 21h = CD 21.

_PAD = bytes([0xC3]) * 0x180      # RET, and room so the handler offsets lie in the segment


@needs_ndisasm
def test_setvec_targets_finds_vector_and_offset():
    from tpfidb.tpnames import setvec_targets
    code = (bytes([0x0E, 0x1F]) + bytes([0xBA]) + _w(0x0140) + bytes([0xB8]) + _w(0x2524)
            + bytes([0xCD, 0x21]) + _PAD)
    assert setvec_targets(code, [], 0x100) == {0x24: {0x140}}


@needs_ndisasm
def test_setvec_requires_ds_equal_cs():
    from tpfidb.tpnames import setvec_targets
    code = bytes([0xBA]) + _w(0x0140) + bytes([0xB8]) + _w(0x2524) + bytes([0xCD, 0x21]) + _PAD
    assert setvec_targets(code, [], 0x100) == {}


@needs_ndisasm
def test_setvec_ah_from_register_is_ignored():
    from tpfidb.tpnames import setvec_targets
    code = (bytes([0x0E, 0x1F]) + bytes([0xBA]) + _w(0x0140) + bytes([0x89, 0xD8])
            + bytes([0xCD, 0x21]) + _PAD)
    assert setvec_targets(code, [], 0x100) == {}


@needs_ndisasm
def test_setvec_other_dos_function_is_ignored():
    from tpfidb.tpnames import setvec_targets
    code = (bytes([0x0E, 0x1F]) + bytes([0xBA]) + _w(0x0140) + bytes([0xB8]) + _w(0x3524)
            + bytes([0xCD, 0x21]) + _PAD)
    assert setvec_targets(code, [], 0x100) == {}


@needs_ndisasm
def test_setvec_halves_mov_ds_and_consecutive_vectors():
    """AH and AL loaded apart; DS = CS through `MOV AX,CS; MOV DS,AX`; a function-25h INT keeps
    the registers, so the second set-vector still sees DS; a relocated DX gives nothing."""
    from tpfidb.tpnames import setvec_sites, setvec_targets
    code = (bytes([0x8C, 0xC8, 0x8E, 0xD8])                       # 0000 mov ax,cs / mov ds,ax
            + bytes([0xBA]) + _w(0x0150)                          # 0004 mov dx,0150h
            + bytes([0xB4, 0x25, 0xB0, 0x00])                     # 0007 mov ah,25h / mov al,0
            + bytes([0xCD, 0x21])                                 # 000b int 21h
            + bytes([0xBA]) + _w(0x0160)                          # 000d mov dx,0160h
            + bytes([0xB8]) + _w(0x253F) + bytes([0xCD, 0x21])    # 0010 mov ax,253fh / int 21h
            + bytes([0xBA]) + _w(0x0123)                          # 0015 mov dx,SEG (reloc 0016)
            + bytes([0xB8]) + _w(0x2523) + bytes([0xCD, 0x21])    # 0018
            + _PAD)
    assert setvec_targets(code, [], 0x100, {0x0016}) == {0x00: {0x150}, 0x3F: {0x160}}
    assert setvec_sites(code, [], 0x100, {0x0016}) == [(0x0B, 0x00, {0x150}),
                                                        (0x13, 0x3F, {0x160})]


@needs_ndisasm
def test_setvec_sp_write_drops_the_tracked_stack():
    """PUSH BX; PUSH CS; ADD SP,2; POP DS pops BX's slot, not CS: DS is not known to be CS."""
    from tpfidb.tpnames import setvec_targets
    tail = bytes([0xBA]) + _w(0x0140) + bytes([0xB8]) + _w(0x2524) + bytes([0xCD, 0x21]) + _PAD
    good = bytes([0x53, 0x0E, 0x1F]) + tail                         # push bx/push cs/pop ds
    bad = bytes([0x53, 0x0E, 0x83, 0xC4, 0x02, 0x1F]) + tail        # ... add sp,2 / pop ds
    assert setvec_targets(good, [], 0x100) == {0x24: {0x140}}
    assert setvec_targets(bad, [], 0x100) == {}


@needs_ndisasm
def test_ordered_stored_targets_orders_by_first_store():
    from tpfidb.tpnames import ordered_stored_targets
    code = (bytes([0xC7, 0x45, 0x10]) + _w(0x0050)      # 0000 mov word [di+10h],0050h
            + bytes([0x8C, 0x4D, 0x12])                  # 0005 mov [di+12h],cs   -> 0050
            + bytes([0xB8]) + _w(0x0040)                 # 0008 mov ax,0040h
            + bytes([0x89, 0x45, 0x14])                  # 000b mov [di+14h],ax
            + bytes([0x8C, 0x4D, 0x16])                  # 000e mov [di+16h],cs   -> 0040
            + bytes([0xC7, 0x45, 0x18]) + _w(0x0050)     # 0011 mov word [di+18h],0050h (again)
            + bytes([0x8C, 0x4D, 0x1A])                  # 0016 mov [di+1ah],cs
            + bytes([0xC3]) * 0x80)
    assert ordered_stored_targets(code, [], 0x100, set(), (0, len(code))) == [0x50, 0x40]
    # a span from the second store on: 0040 is first stored before 0050's second store
    assert ordered_stored_targets(code, [], 0x100, set(), (0x0B, len(code))) == [0x40, 0x50]
    assert ordered_stored_targets(code, [], 0x100, set(), (0x19, len(code))) == []


@needs_ndisasm
@pytest.mark.parametrize("code", [
    # path B (taken by nothing special) sets only AL = 24h; path A sets AX = 2524h, then AL = 0
    bytes([0x0E, 0x1F, 0x84, 0xC9, 0x74, 0x04, 0xB0, 0x24, 0xEB, 0x06,
           0xB0, 0x24, 0xB4, 0x25, 0xB0, 0x00]),
    # the same two paths swapped: the jump skips to the AL-only path
    bytes([0x0E, 0x1F, 0x84, 0xC9, 0x74, 0x08, 0xB0, 0x24, 0xB4, 0x25, 0xB0, 0x00,
           0xEB, 0x02, 0xB0, 0x24]),
], ids=["al-only-falls-through", "al-only-jumped-to"])
def test_setvec_halves_never_pair_across_a_join(code):
    """Both paths reach `MOV AH,25h; MOV DX,0140h; INT 21h`; one with AL = 24h, the other with
    AL = 00h: the vector is not one value, so nothing is found (a stale AL key once gave 24h)."""
    from tpfidb.tpnames import setvec_targets
    tail = bytes([0xB4, 0x25, 0xBA]) + _w(0x0140) + bytes([0xCD, 0x21]) + _PAD
    assert setvec_targets(code + tail, [], 0x100) == {}


@needs_ndisasm
def test_setvec_requires_one_dx_value():
    """DX = 0140h on one path and 0150h on the other: no site."""
    from tpfidb.tpnames import setvec_sites
    code = (bytes([0x0E, 0x1F, 0x84, 0xC9, 0x74, 0x05]) + bytes([0xBA]) + _w(0x0140)
            + bytes([0xEB, 0x03]) + bytes([0xBA]) + _w(0x0150)
            + bytes([0xB8]) + _w(0x2524) + bytes([0xCD, 0x21]) + _PAD)
    assert setvec_sites(code, [], 0x100) == []


# System block A (10 bytes): push cs / pop ds / mov dx,000bh / mov ax,2524h / int 21h: C's
# second instruction (EXE 1001:000b, full-link 0000:000f) handed to DOS as the 24h handler
A_SETVEC = (bytes([0x0E, 0x1F, 0xBA]) + _w(0x000B) + bytes([0xB8]) + _w(0x2524)
            + bytes([0xCD, 0x21]))


def _setvec_src(tmp_path, name, vector):
    d = tmp_path / "rtl"
    d.mkdir(exist_ok=True)
    (d / "T.ASM").write_text(f"CODE\tSEGMENT\tBYTE PUBLIC\nGo:\n\tMOV\tDX,OFFSET {name}\n"
                             f"\tMOV\tAX,dosSetInt*256+{vector}\n\tINT\tDOS\n"
                             "CODE\tENDS\n\tEND\n")
    return d


@needs_ndisasm
def test_tpnames_offset_src_seeds_setvec_target(tmp_path):
    exe, mp, tpl, _ = _crt_inputs(tmp_path, a=A_SETVEC)
    row = [f"System,0013,0000:000f,InC,internal,M.ASM:3,e,{REV}"]
    r, out = _rtlsrc_run(tmp_path, exe, mp, tpl, row, "--offset-src",
                         _setvec_src(tmp_path, "InC", "24H"))
    assert r.returncode == 0, r.stderr
    assert [(x.address, x.name, x.source) for x in read_names(out)] == [
        ("1001:000b", "InC", "rtlsrc")]
    assert (tmp_path / "s.csv").read_text().splitlines() == [
        "address,noreturn", "1001:0000,0", "1001:000a,0", "1001:000b,0"]
    assert "rtlsrc seeds 1; InC in entry 2 [set vector]" in r.stdout.splitlines()
    # without --offset-src the rule is off
    r, out = _rtlsrc_run(tmp_path, exe, mp, tpl, row)
    assert read_names(out) == []
    # a pending row names nothing, even where the bytes and the source agree
    r, out = _rtlsrc_run(tmp_path, exe, mp, tpl,
                         [f"System,0013,0000:000f,InC,internal,M.ASM:3,e,pending"],
                         "--offset-src", _setvec_src(tmp_path, "InC", "24H"))
    assert r.returncode == 0, r.stderr
    assert read_names(out) == []
    assert "set vector" not in r.stdout
    # the source hands the label to DOS for another vector: skipped, with its own reason
    r, out = _rtlsrc_run(tmp_path, exe, mp, tpl, row, "--offset-src",
                         _setvec_src(tmp_path, "InC", "23H"))
    assert read_names(out) == []
    assert ("rtlsrc skipped 1; System.InC (set-vector target, but the RTL source hands it to "
            "DOS for no such vector)") in r.stdout.splitlines()


# --- FID full-hash twins (tpnames --twins, 4.0) ----------------------------------------------

TWINHDR = "unit,unit_len,address,name,kind,full_hash,evidence,reviewer\n"
H16 = "0123456789abcdef"


def _twins(tmp_path, rows):
    f = tmp_path / "fid-twins.csv"
    f.write_text(TWINHDR + "".join(r + "\n" for r in rows))
    return f


@needs_ndisasm
def test_twins_placed_like_rtlsrc_with_source_fidtwin(tmp_path):
    """A reviewed twin row is placed through its block like an rtlsrc row (here a near CALL
    target: named and seeded) and gets source fidtwin; a pending one names nothing; the
    TPNAMES line counts rtlsrc and fidtwin rows apart."""
    exe, mp, tpl, _ = _crt_inputs(tmp_path)
    tw = _twins(tmp_path, [f"System,0010,0000:0003,TwinA,internal,{H16},e,{REV}",
                           f"System,0010,0000:0004,TwinP,internal,{H16},e,pending"])
    r, out = _rtlsrc_run(tmp_path, exe, mp, tpl, [
        f"System,0010,0000:000c,InC,internal,M.ASM:3,e,{REV}"], "--twins", tw)
    assert r.returncode == 0, r.stderr
    assert [(x.address, x.name, x.source) for x in read_names(out)] == [
        ("1001:0008", "InC", "rtlsrc"), ("1001:0003", "TwinA", "fidtwin")]
    assert r.stdout.splitlines()[-1].endswith(
        "syspas 0, rtlsrc 1, fidtwin 1), 2 entries placed, 2/3 blocks linked")
    assert "1001:0003,0" in (tmp_path / "s.csv").read_text().splitlines()


@needs_ndisasm
def test_twins_all_pending_leave_output_unchanged(tmp_path):
    exe, mp, tpl, _ = _crt_inputs(tmp_path)
    rows = [f"System,0010,0000:000c,InC,internal,M.ASM:3,e,{REV}"]
    r, out = _rtlsrc_run(tmp_path, exe, mp, tpl, rows)
    names, seeds = out.read_bytes(), (tmp_path / "s.csv").read_bytes()
    tw = _twins(tmp_path, [f"System,0010,0000:0003,TwinA,internal,{H16},e,pending"])
    r2, out2 = _rtlsrc_run(tmp_path, exe, mp, tpl, rows, "--twins", tw)
    assert r.returncode == 0 and r2.returncode == 0, r2.stderr
    assert out2.read_bytes() == names and (tmp_path / "s.csv").read_bytes() == seeds


@needs_ndisasm
def test_twins_and_rtlsrc_listing_one_address_or_name_is_error(tmp_path):
    exe, mp, tpl, _ = _crt_inputs(tmp_path)
    rows = [f"System,0010,0000:000c,InC,internal,M.ASM:3,e,{REV}"]
    for twin in (f"System,0010,0000:000c,Other,internal,{H16},e,pending",
                 f"System,0010,0000:0003,InC,internal,{H16},e,pending"):
        r, out = _rtlsrc_run(tmp_path, exe, mp, tpl, rows, "--twins",
                             _twins(tmp_path, [twin]))
        assert r.returncode == 1 and "both list" in r.stderr, r.stderr
        assert not out.exists()


@needs_ndisasm
def test_twin_clash_is_reported_as_a_fidtwin_row(tmp_path):
    """A twin row that clashes with a tier row is named a `fidtwin row` in the error (it was
    reported as an rtlsrc row)."""
    exe, mp, tpl, _ = _crt_inputs(tmp_path)
    tiers = tmp_path / "tiers.csv"
    tiers.write_text("address,name,unit,source\n0000:0000,HaltError,System,same-slot\n")
    tw = _twins(tmp_path, [f"System,0010,0000:0003,HaltError,internal,{H16},e,{REV}"])
    r, out = _rtlsrc_run(tmp_path, exe, mp, tpl, [
        f"System,0010,0000:000c,InC,internal,M.ASM:3,e,{REV}"], "--tiers", tiers, "--twins", tw)
    assert r.returncode == 1, r.stderr
    assert "fidtwin row System.HaltError lands on" in r.stderr, r.stderr
    assert "1001:0000 already names it" in r.stderr and "rtlsrc row" not in r.stderr
    assert not out.exists()


def test_twins_need_rtlsrc(tmp_path):
    exe, mp, tpl = _synthetic_inputs(tmp_path, [A, B, C], A + C)
    r = _run("--exe", exe, "--map", mp, "--tpl", tpl, "--int-dir", tmp_path, "--twins",
             _twins(tmp_path, []), "--out", tmp_path / "n.csv", "--entries", tmp_path / "e.csv")
    assert r.returncode == 2 and "--twins needs --rtlsrc" in r.stderr


def test_read_twin_rows_validation(tmp_path):
    from tpfidb import srcnames
    ok = f"System,2ac1,0000:015e,PrintString,entry:152,{H16},e,pending"
    rows = srcnames.read_twin_rows(_twins(tmp_path, [ok]))
    assert rows[0].where == f"FIDHASH:{H16}" and rows[0].kind == "entry:152"
    for bad, why in ((ok.replace("System", "Crt", 1), "unit"),
                     (ok.replace("entry:152", "public"), "kind"),
                     (ok.replace(H16, H16[:-1]), "full_hash"),
                     (ok.replace("pending", "me"), "reviewer"),
                     (ok.replace(",e,", ",,"), "empty evidence")):
        with pytest.raises(ValueError, match=why):
            srcnames.read_twin_rows(_twins(tmp_path, [bad]))
    with pytest.raises(ValueError, match="listed twice"):
        srcnames.read_twin_rows(_twins(tmp_path, [ok, ok.replace("0000:015e", "0000:0160")]))
    with pytest.raises(ValueError, match="header"):
        (tmp_path / "h.csv").write_text(SRCHDR)
        srcnames.read_twin_rows(tmp_path / "h.csv")


def test_committed_fid_twins_40_reads():
    from tpfidb import srcnames
    rows = srcnames.read_twin_rows(ROOT / "data" / "inputs" / "fid-twins-40.csv")
    assert len(rows) == 9 and all(s.unit_len == "2ac1" for s in rows)


B40 = ROOT / "local" / "build" / "40"


@needs_ndisasm
@pytest.mark.skipif(not (B40 / "OVERLAP" / "OVERLAP.EXE").exists()
                    or not (ROOT / "local" / "tp" / "40" / "TURBO.TPL").exists(),
                    reason="Borland input absent")
def test_real_fid_twins_40_land_on_their_hash_twins(tmp_path):
    """With the committed (reviewed) rows of data/inputs/fid-twins-40.csv, OVERLAP names exactly
    the nine 4.0 addresses whose FID full hash the ExportFidHashes run measured as the twins
    of the other versions' names; with every row set back to pending (built here) the output
    is the same as without --twins."""
    rev = ROOT / "data" / "inputs" / "fid-twins-40.csv"
    assert rev.read_text().count(",controller+review\n") == 9
    f = tmp_path / "pending.csv"
    f.write_text(rev.read_text().replace(",controller+review\n", ",pending\n"))
    assert ",controller+review" not in f.read_text()
    b = B40 / "OVERLAP"
    base = ["--exe", b / "OVERLAP.EXE", "--map", b / "OVERLAP.MAP",
            "--tpl", ROOT / "local/tp/40/TURBO.TPL", "--int-dir", ROOT / "local/tp/40",
            "--tiers", ROOT / "data/reports/names-40.csv",
            "--rtlsrc", ROOT / "data/inputs/rtl-names-40.csv",
            "--offset-src", ROOT / "local/round1/rtl00"]
    outs = {}
    for tag, extra in (("none", []), ("pending", ["--twins", f]), ("rev", ["--twins", rev])):
        d = tmp_path / tag
        d.mkdir()
        r = _run(*base, *extra, "--out", d / "n.csv", "--entries", d / "e.csv",
                 "--seeds", d / "s.csv")
        assert r.returncode == 0, r.stderr
        outs[tag] = d
    for x in ("n.csv", "s.csv"):
        assert (outs["pending"] / x).read_bytes() == (outs["none"] / x).read_bytes()
    got = {(x.address, x.name) for x in read_names(outs["rev"] / "n.csv")
           if x.source == "fidtwin"}
    assert got == {("114f:015e", "PrintString"), ("114f:01a0", "PrintChar"),
                   ("114f:114a", "RandInt"), ("114f:1514", "DF48_DigitStr"),
                   ("114f:1550", "DF48_Power10"), ("114f:1834", "DoFunction"),
                   ("114f:1f3d", "GetFPos"), ("114f:1f54", "GetFSize"),
                   ("114f:1f86", "FileData")}
