"""Cross-version collision exclusion (synthetic hashes, no Ghidra)."""
import subprocess
from pathlib import Path

import pytest

from tpfidb.collisions import Exclusion, HashRow, exclusions, read_hashes, write_exclude

V6, V7, V71 = ("Turbo Pascal/6.0 (10-23-1990)/real-mode", "Turbo Pascal/7.0 (1992)/real-mode",
               "Turbo Pascal/7.01/real-mode")


def _r(name, h, source="IMPORTED", prog="P.EXE", addr="1000:0000"):
    return HashRow(prog, addr, name, source, h)


def test_same_name_in_every_version_is_kept():
    libs = {V6: [_r("System.RangeCheck", "aa")], V7: [_r("System.RangeCheck", "aa")],
            V71: [_r("System.RangeCheck", "aa")]}
    assert exclusions(libs) == []


def test_renamed_across_versions_excludes_both_names():
    # TV 1.0 FreeBufMem and TV 2.0 DisposeCache: one code, two names
    libs = {V6: [_r("Memory.FreeBufMem", "bb")], V7: [_r("Memory.DisposeCache", "bb")]}
    got = exclusions(libs)
    assert [(e.library, e.name, e.full_hash) for e in got] == [
        (V6, "Memory.FreeBufMem", "bb"), (V7, "Memory.DisposeCache", "bb")]
    assert got[0].others == (f"{V7}: Memory.DisposeCache",)


def test_unnamed_in_another_version_excludes():
    # 6.0 DoneMemory's code is an unnamed private routine in 7.0
    libs = {V6: [_r("Memory.DoneMemory", "cc")],
            V7: [_r("FUN_1000_0010", "cc", source="DEFAULT"), _r("Memory.DoneMemory", "dd")]}
    got = exclusions(libs)
    assert [(e.library, e.name) for e in got] == [(V6, "Memory.DoneMemory")]
    assert got[0].others == (f"{V7}: (unnamed)",)


def test_unit_init_blocks_sharing_one_skeleton():
    libs = {V6: [_r("Crt.@init", "ee"), _r("Dos.@init", "ee")],
            V7: [_r("Crt.@init", "ee", addr="1000:0100")]}
    got = {(e.library, e.name) for e in exclusions(libs)}
    # 7.0 has the hash only as Crt.@init: 6.0's Dos.@init is not among its names (excluded);
    # Crt.@init is among the other library's names on both sides (kept).
    assert got == {(V6, "Dos.@init")}


def test_same_version_duplicates_are_not_this_rule():
    libs = {V6: [_r("A.X", "ff"), _r("B.Y", "ff")]}
    assert exclusions(libs) == []


def test_unhashed_rows_are_ignored():
    libs = {V6: [_r("A.X", "")], V7: [_r("FUN_1", "", source="DEFAULT")]}
    assert exclusions(libs) == []


def test_read_and_write(tmp_path):
    p = tmp_path / "h.csv"
    p.write_text("address,name,source,code_units,full_hash\n1000:0000,Crt.@init,IMPORTED,9,00ff\n"
                 "1000:0010,FUN_1000_0010,DEFAULT,,\n")
    rows = read_hashes(p, "P.EXE")
    assert rows == [HashRow("P.EXE", "1000:0000", "Crt.@init", "IMPORTED", "00ff"),
                    HashRow("P.EXE", "1000:0010", "FUN_1000_0010", "DEFAULT", "")]
    out = tmp_path / "x.tsv"
    write_exclude([Exclusion(V6, "Crt.@init", "00ff", ("x",))], out)
    assert out.read_text() == f"{V6}\tCrt.@init\t00ff\n"
    bad = tmp_path / "bad.csv"
    bad.write_text("address,name\n")
    with pytest.raises(ValueError):
        read_hashes(bad, "P.EXE")


def test_fidcollisions_cli(tmp_path):
    a, b = tmp_path / "a.csv", tmp_path / "b.csv"
    a.write_text("address,name,source,code_units,full_hash\n1000:0000,Memory.FreeBufMem,IMPORTED,48,bb\n")
    b.write_text("address,name,source,code_units,full_hash\n1000:0000,Memory.DisposeCache,IMPORTED,48,bb\n")
    out, rep = tmp_path / "x.tsv", tmp_path / "x.csv"
    script = Path(__file__).resolve().parent.parent / "scripts" / "fidcollisions"
    r = subprocess.run([str(script), "--out", str(out), "--report", str(rep),
                        f"{V6}={a}", f"{V7}={b}"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert out.read_text().splitlines() == [f"{V6}\tMemory.FreeBufMem\tbb",
                                            f"{V7}\tMemory.DisposeCache\tbb"]
    assert r.stdout.splitlines()[-1] == "COLLISIONS 2 excluded (6.0 (10-23-1990) 1, 7.0 (1992) 1)"
    assert rep.read_text().splitlines()[0] == "library,name,full_hash,programs,others,rules"


def test_names_compare_case_insensitively():
    """Pascal identifiers: 6.0's COLORSEL.REGISTERCOLORSEL is 7.0's ColorSel.RegisterColorSel."""
    libs = {V6: [_r("COLORSEL.REGISTERCOLORSEL", "aa")], V7: [_r("ColorSel.RegisterColorSel", "aa")]}
    assert exclusions(libs) == []


def test_init_blocks_rule_excludes_every_unit_init():
    """Dos.@init in a held-out program hashes like Crt.@init, but no probe links Dos' @init, so
    the cross-version rule cannot see it; init_blocks=True keeps every `@init` out."""
    libs = {V6: [_r("Crt.@init", "ee"), _r("Crt.Delay", "dd")], V7: [_r("Crt.@init", "ee")]}
    assert exclusions(libs) == []
    got = exclusions(libs, init_blocks=True)
    assert [(e.library, e.name, e.others) for e in got] == [
        (V6, "Crt.@init", ("(unit initialization block)",)),
        (V7, "Crt.@init", ("(unit initialization block)",))]


def test_fidcollisions_cli_init_blocks(tmp_path):
    a = tmp_path / "a.csv"
    a.write_text("address,name,source,code_units,full_hash\n1000:0000,Crt.@init,IMPORTED,18,ee\n")
    out, rep = tmp_path / "x.tsv", tmp_path / "x.csv"
    script = Path(__file__).resolve().parent.parent / "scripts" / "fidcollisions"
    r = subprocess.run([str(script), "--init-blocks", "--out", str(out), "--report", str(rep),
                        f"{V6}={a}"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert out.read_text() == f"{V6}\tCrt.@init\tee\n"


def test_siblings_with_the_same_names_in_both_versions_are_kept():
    """Graph.GetMaxX/GetMaxY share one skeleton in every version; FID separates them by
    parent/child relations, so neither is excluded (round 1: excluding them cost ~30 correct
    6.0 rows and removed no wrong one)."""
    libs = {V6: [_r("Graph.GetMaxX", "aa"), _r("Graph.GetMaxY", "aa")],
            V7: [_r("Graph.GetMaxX", "aa"), _r("Graph.GetMaxY", "aa")]}
    assert exclusions(libs) == []


def test_sibling_missing_in_another_version_is_excluded():
    """N is excluded when another library has the hash but not under N."""
    libs = {V6: [_r("Graph.GetMaxX", "aa"), _r("Graph.GetMaxY", "aa")],
            V7: [_r("Graph.GetMaxX", "aa")]}
    got = exclusions(libs)
    assert [(e.library, e.name, e.others) for e in got] == [
        (V6, "Graph.GetMaxY", (f"{V7}: Graph.GetMaxX",))]


def test_named_somewhere_in_another_version_keeps_it_even_beside_an_unnamed_copy():
    """Rule 1 alone: V7 names the hash A.X too, so V6's A.X is kept. With rule 3, V7's own
    A.X goes (V7 has the hash unnamed); V6 has no unnamed twin of its own and keeps it."""
    libs = {V6: [_r("A.X", "aa")],
            V7: [_r("A.X", "aa"), _r("FUN_1", "aa", source="DEFAULT", addr="1000:0100")]}
    assert exclusions(libs) == []
    got = exclusions(libs, unnamed_twins=True)
    assert [(e.library, e.name, e.rules) for e in got] == [(V7, "A.X", (3,))]


# --- rule 3: an unnamed twin in the same library ------------------------------------------

def test_unnamed_twin_in_the_same_library_excludes_the_name():
    """7.x System.InOutProc has the full hash of the unnamed FlushProc 14 bytes after it."""
    libs = {V7: [_r("System.InOutProc", "a5", prog="PROBETXT", addr="1096:0619"),
                 _r("FUN_1096_0627", "a5", source="DEFAULT", prog="PROBETXT", addr="1096:0627")]}
    assert exclusions(libs) == []   # rules 1-2 do not see it
    got = exclusions(libs, unnamed_twins=True)
    assert [(e.library, e.name, e.full_hash, e.others, e.programs, e.rules) for e in got] == [
        (V7, "System.InOutProc", "a5", ("(unnamed twin in the same library)",), ("PROBETXT",),
         (3,))]


def test_unnamed_twin_in_another_probe_of_the_same_library_excludes():
    libs = {V7: [_r("System.InOutProc", "a5", prog="P1"),
                 _r("FUN_1", "a5", source="ANALYSIS", prog="P2")]}
    assert [e.name for e in exclusions(libs, unnamed_twins=True)] == ["System.InOutProc"]


def test_named_sibling_with_the_same_hash_is_not_rule_3():
    libs = {V7: [_r("Graph.GetMaxX", "aa"), _r("Graph.GetMaxY", "aa", addr="1000:0010")]}
    assert exclusions(libs, unnamed_twins=True) == []


def test_rule_3_does_not_reach_other_libraries_unnamed_code_beyond_rule_1():
    """An unnamed copy in ANOTHER library is rule 1's business (it excludes there unless
    that library also names the hash N)."""
    libs = {V6: [_r("A.X", "aa")], V7: [_r("FUN_1", "aa", source="DEFAULT")]}
    got = exclusions(libs, unnamed_twins=True)
    assert [(e.library, e.name, e.rules) for e in got] == [(V6, "A.X", (1,))]


def test_rules_accumulate_on_one_exclusion():
    libs = {V6: [_r("Crt.@init", "ee"), _r("FUN_1", "ee", source="DEFAULT", addr="1000:0010")]}
    got = exclusions(libs, init_blocks=True, unnamed_twins=True)
    assert [(e.name, e.rules) for e in got] == [("Crt.@init", (2, 3))]
    assert got[0].others == ("(unit initialization block)", "(unnamed twin in the same library)")


def test_fidcollisions_cli_unnamed_twins(tmp_path):
    a = tmp_path / "a.csv"
    a.write_text("address,name,source,code_units,full_hash\n"
                 "1096:0619,System.InOutProc,IMPORTED,6,a5\n1096:0627,FUN_1096_0627,DEFAULT,6,a5\n")
    out, rep = tmp_path / "x.tsv", tmp_path / "x.csv"
    script = Path(__file__).resolve().parent.parent / "scripts" / "fidcollisions"
    r = subprocess.run([str(script), "--out", str(out), "--report", str(rep), f"{V7}={a}"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert out.read_text() == ""
    r = subprocess.run([str(script), "--unnamed-twins", "--out", str(out), "--report", str(rep),
                        f"{V7}={a}"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert out.read_text() == f"{V7}\tSystem.InOutProc\ta5\n"
    assert " rule 3 " in r.stdout.splitlines()[0]
    assert rep.read_text().splitlines()[1].endswith(",3")
