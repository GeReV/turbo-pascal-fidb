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
    parent/child relations, so neither is excluded (excluding them was measured to cost ~30
    correct 6.0 rows and remove no wrong one)."""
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


# Rule 4: differently named twins in one library


def _stubs():
    return {V7: [_r("System.RealAddP", "9a", addr="1000:0000"),
                 _r("System.RealSubP", "9a", addr="1000:000a"),
                 _r("System.RealMulP", "9a", addr="1000:0014"),
                 _r("System.RealDivP", "9a", addr="1000:001e"),
                 _r("System.Other", "77", addr="1000:0028")]}


def test_named_twins_with_different_names_are_all_excluded():
    """The four RealxxxP stubs share one hash; FID matched RealSubP as RealDivP."""
    libs = _stubs()
    assert exclusions(libs, unnamed_twins=True) == []     # rules 1-3 do not see it
    got = exclusions(libs, named_twins=True)
    assert [(e.name, e.full_hash, e.rules) for e in got] == [
        ("System.RealAddP", "9a", (4,)), ("System.RealDivP", "9a", (4,)),
        ("System.RealMulP", "9a", (4,)), ("System.RealSubP", "9a", (4,))]
    assert got[3].others == (
        "(differently named twin in the same library: System.RealAddP, System.RealDivP, "
        "System.RealMulP)",)


def test_same_name_twin_stays():
    """One name on two copies of one hash (two probes, or case only) is not a twin group."""
    libs = {V7: [_r("System.RealAddP", "9a", prog="P1"), _r("SYSTEM.REALADDP", "9a", prog="P2"),
                 _r("System.RealAddP", "9a", prog="P3", addr="1000:0040")]}
    assert exclusions(libs, named_twins=True) == []


def test_named_twins_restricted_to_groups_with_a_listed_name():
    """With twin_names, a group goes only if every one of its names is listed for that
    library: Graph's GetMaxX/GetMaxY siblings (FID separates them, and they were
    scored correct) stay, and so does a mixed group (InOutProc, rtl, with the rtlsrc FlushProc)."""
    libs = _stubs()
    libs[V7] += [_r("Graph.GetMaxX", "aa"), _r("Graph.GetMaxY", "aa", addr="1000:0050"),
                 _r("System.InOutProc", "a5"), _r("System.FlushProc", "a5", addr="1000:0060")]
    libs[V71] = [_r("System.RealAddP", "9a"), _r("System.RealSubP", "9a", addr="1000:000a")]
    names = {V7: {"SYSTEM.REALADDP", "SYSTEM.REALSUBP", "SYSTEM.REALMULP", "SYSTEM.REALDIVP",
                  "SYSTEM.FLUSHPROC"}}
    got = exclusions(libs, named_twins=True, twin_names=names)
    assert sorted((e.library, e.name) for e in got) == [
        (V7, "System.RealAddP"), (V7, "System.RealDivP"), (V7, "System.RealMulP"),
        (V7, "System.RealSubP")]
    assert len(exclusions(libs, named_twins=True)) == 10   # unrestricted: Graph and 7.01 too


def test_fidcollisions_cli_named_twins(tmp_path):
    a = tmp_path / "a.csv"
    a.write_text("address,name,source,code_units,full_hash\n"
                 "1000:0000,System.RealAddP,IMPORTED,7,9a\n1000:000a,System.RealSubP,IMPORTED,7,9a\n"
                 "1000:0020,Graph.GetMaxX,IMPORTED,7,aa\n1000:0030,Graph.GetMaxY,IMPORTED,7,aa\n")
    n = tmp_path / "NAMES.csv"
    n.write_text("address,name,unit,source\n1000:0000,RealAddP,System,rtlsrc\n"
                 "1000:000a,RealSubP,System,rtlsrc\n"
                 "1000:0020,GetMaxX,Graph,tpmap\n")
    out, rep = tmp_path / "x.tsv", tmp_path / "x.csv"
    script = Path(__file__).resolve().parent.parent / "scripts" / "fidcollisions"
    r = subprocess.run([str(script), "--named-twins", "--twin-names", f"{V7}={n}", "--out",
                        str(out), "--report", str(rep), f"{V7}={a}"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert out.read_text() == (f"{V7}\tSystem.RealAddP\t9a\n{V7}\tSystem.RealSubP\t9a\n")
    assert all(" rule 4 " in x for x in r.stdout.splitlines()[:2])
    r = subprocess.run([str(script), "--twin-names", f"{V7}={n}", "--out", str(out), "--report",
                        str(rep), f"{V7}={a}"], capture_output=True, text=True)
    assert r.returncode == 2


def test_rtlsrc_in_one_probe_other_source_in_another_is_an_error(tmp_path):
    """A name rtlsrc-sourced in one probe and from another source in another probe of the
    same library makes rule 4's restriction depend on the probe read: refused."""
    from tpfidb.collisions import source_names
    p1, p2, p3 = tmp_path / "1.csv", tmp_path / "2.csv", tmp_path / "3.csv"
    p1.write_text("address,name,unit,source\n1000:0000,RealAddP,System,rtlsrc\n")
    p2.write_text("address,name,unit,source\n1000:0000,RealAddP,System,tpmap\n")
    p3.write_text("address,name,unit,source\n1000:0000,REALADDP,System,rtlsrc\n"
                  "1000:0010,GetMaxX,Graph,tpmap\n1000:0020,GetMaxX,Graph,syspas\n")
    assert source_names([p1, p3], "rtlsrc") == {"SYSTEM.REALADDP"}   # case-insensitive; mixed non-rtlsrc is fine
    with pytest.raises(ValueError, match=r"SYSTEM.REALADDP \(rtlsrc/tpmap\)"):
        source_names([p1, p2], "rtlsrc")
    a = tmp_path / "a.csv"
    a.write_text("address,name,source,code_units,full_hash\n1000:0000,System.RealAddP,IMPORTED,7,9a\n")
    script = Path(__file__).resolve().parent.parent / "scripts" / "fidcollisions"
    r = subprocess.run([str(script), "--named-twins", "--twin-names", f"{V7}={p1}", "--twin-names",
                        f"{V7}={p2}", "--out", str(tmp_path / "x.tsv"), "--report",
                        str(tmp_path / "x.csv"), f"{V7}={a}"], capture_output=True, text=True)
    assert r.returncode == 2 and "SYSTEM.REALADDP" in r.stderr
    r = subprocess.run([str(script), "--named-twins", "--twin-names", f"{V7}={p1}", "--twin-names",
                        f"{V71}={p2}", "--out", str(tmp_path / "x.tsv"), "--report",
                        str(tmp_path / "x.csv"), f"{V7}={a}"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr   # other library: not a conflict


# --- rule 5: the rule 1 group ----------------------------------------------------------------

V4, V5 = "Turbo Pascal/4.0/real-mode", "Turbo Pascal/5.0/real-mode"


def _ellipse_sector():
    """The measured shape: 4.0 holds the hash on Ellipse and on an unnamed function; 5.0 and
    7.0 hold it on Sector and on Ellipse (two probes, two programs)."""
    return {V4: [_r("Graph.Ellipse", "c1"), _r("FUN_11f8_1f17", "c1", source="DEFAULT",
                                              addr="1000:0027")],
            V5: [_r("Graph.Sector", "c1"), _r("Graph.Ellipse", "c1", addr="1000:0030")],
            V7: [_r("Graph.Sector", "c1", prog="A"), _r("Graph.Ellipse", "c1", prog="B"),
                 _r("System.Other", "d2")]}


def test_rule1_group_takes_the_whole_identical_code_group():
    libs = _ellipse_sector()
    base = {(e.library, e.name) for e in exclusions(libs, unnamed_twins=True)}
    # without rule 5: Sector goes (rule 1) and 4.0's Ellipse (rule 3); 5.0/7.0 Ellipse stay
    assert base == {(V4, "Graph.Ellipse"), (V5, "Graph.Sector"), (V7, "Graph.Sector")}
    got = exclusions(libs, unnamed_twins=True, rule1_groups=True)
    assert sorted((e.library, e.name, e.rules) for e in got) == [
        (V4, "Graph.Ellipse", (3, 5)), (V5, "Graph.Ellipse", (5,)), (V5, "Graph.Sector", (1,)),
        (V7, "Graph.Ellipse", (5,)), (V7, "Graph.Sector", (1,))]
    e = next(x for x in got if x.library == V7 and x.name == "Graph.Ellipse")
    assert e.others == ("(identical code of a rule 1 exclusion: Graph.Sector)",)
    assert e.programs == ("B",) and e.full_hash == "c1"


def test_rule1_group_needs_a_rule1_exclusion():
    """Rules 2-4 start no group: an unnamed twin (rule 3) leaves other libraries' copies of
    the name alone, and a hash every library names alike is untouched."""
    libs = {V6: [_r("System.InOutProc", "a5"), _r("FUN_1", "a5", source="DEFAULT")],
            V7: [_r("System.InOutProc", "a5")],
            V71: [_r("Crt.@init", "ee"), _r("Dos.@init", "ee", addr="1000:0010")]}
    plain = exclusions(libs, init_blocks=True, unnamed_twins=True)
    assert exclusions(libs, init_blocks=True, unnamed_twins=True, rule1_groups=True) == plain
    assert {(e.library, e.name) for e in plain} == {
        (V6, "System.InOutProc"), (V71, "Crt.@init"), (V71, "Dos.@init")}


def test_rule1_group_leaves_other_hashes_of_a_name():
    libs = _ellipse_sector()
    libs[V7].append(_r("Graph.Ellipse", "e9", prog="C"))  # another body of Ellipse
    got = exclusions(libs, unnamed_twins=True, rule1_groups=True)
    assert (V7, "Graph.Ellipse", "e9") not in {(e.library, e.name, e.full_hash) for e in got}


def test_fidcollisions_cli_rule1_groups(tmp_path):
    a, b = tmp_path / "a.csv", tmp_path / "b.csv"
    a.write_text("address,name,source,code_units,full_hash\n"
                 "1000:0000,Graph.Ellipse,IMPORTED,12,c1\n")
    b.write_text("address,name,source,code_units,full_hash\n"
                 "1000:0000,Graph.Sector,IMPORTED,12,c1\n1000:0030,Graph.Ellipse,IMPORTED,12,c1\n")
    out, rep = tmp_path / "x.tsv", tmp_path / "x.csv"
    script = Path(__file__).resolve().parent.parent / "scripts" / "fidcollisions"
    args = [str(script), "--out", str(out), "--report", str(rep), f"{V4}={a}", f"{V5}={b}"]
    r = subprocess.run(args, capture_output=True, text=True)
    assert r.returncode == 0 and out.read_text() == f"{V5}\tGraph.Sector\tc1\n"
    r = subprocess.run(args + ["--rule1-groups"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert out.read_text() == (f"{V4}\tGraph.Ellipse\tc1\n{V5}\tGraph.Ellipse\tc1\n"
                               f"{V5}\tGraph.Sector\tc1\n")   # 4.0's Ellipse too: any library
    assert " rule 5 " in r.stdout.splitlines()[0]


def test_source_names_takes_a_set_of_sources(tmp_path):
    """Rule 4's restriction reads rtlsrc and fidtwin rows together (both are reviewed rows
    placed like RTL-source labels); one of each across probes is not a conflict."""
    from tpfidb.collisions import source_names
    p1, p2, p3 = tmp_path / "1.csv", tmp_path / "2.csv", tmp_path / "3.csv"
    p1.write_text("address,name,unit,source\n1000:0000,RealAddP,System,rtlsrc\n"
                  "1000:0010,FileData,System,fidtwin\n")
    p2.write_text("address,name,unit,source\n1000:0010,FileData,System,rtlsrc\n")
    p3.write_text("address,name,unit,source\n1000:0010,FileData,System,tpmap\n")
    assert source_names([p1], "rtlsrc") == {"SYSTEM.REALADDP"}
    assert source_names([p1, p2], {"rtlsrc", "fidtwin"}) == {"SYSTEM.REALADDP", "SYSTEM.FILEDATA"}
    with pytest.raises(ValueError, match=r"SYSTEM.FILEDATA \(fidtwin/tpmap\)"):
        source_names([p1, p3], {"rtlsrc", "fidtwin"})
