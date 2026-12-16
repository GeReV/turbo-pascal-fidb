"""Picking held-out programs from an install (synthetic sources, not Borland's)."""
from tpfidb.heldout import is_program, programs, staged_sources


def test_is_program():
    assert is_program("{ demo }\nprogram Foo;\nbegin end.")
    assert is_program("(* x *) PROGRAM Foo; begin end.")
    assert is_program("uses Crt;\nbegin end.")              # headerless main program
    assert not is_program("{ c }\nunit Foo;\ninterface\nimplementation\nend.")
    assert not is_program("{$O+}\nunit Foo;\ninterface\nimplementation\nend.")
    assert is_program("{ unit Foo; in a comment }\nbegin end.")


def test_programs_and_staged_sources(tmp_path):
    (tmp_path / "A.PAS").write_text("program A; begin end.")
    (tmp_path / "U.PAS").write_text("unit U; interface implementation end.")
    (tmp_path / "S.PAS").write_text("unit S; interface implementation end.")
    (tmp_path / "S.TPU").write_bytes(b"TPU")
    (tmp_path / "X.TXT").write_text("program X;")
    assert programs(tmp_path) == ["A"]
    assert [p.name for p in staged_sources(tmp_path)] == ["A.PAS", "U.PAS"]


def test_library_units_drop_our_own_units(tmp_path):
    from tpfidb.heldout import library_units
    from tpfidb.names import NameRow, write_names
    a, b = tmp_path / "a.csv", tmp_path / "b.csv"
    write_names([NameRow("1000:0000", "X", "Crt", "tpmap"),
                 NameRow("1000:0010", "Y", "ProbOvlU", "tpmap"),
                 NameRow("1000:0020", "Main", "PROBE87", "tpmap")], a)
    write_names([NameRow("1000:0000", "A", "System", "syspas"),
                 NameRow("1000:0010", "B", "COLORSEL", "tpmap")], b)
    own = {"PROBOVLU", "PROBE87"}
    assert library_units([a, b], own) == ["COLORSEL", "Crt", "System"]


# --- TP 4.0 (TPMAP) held-out truth -----------------------------------------------------------

def _n(addr, name, unit, source="tpmap"):
    from tpfidb.names import NameRow
    return NameRow(addr, name, unit, source)


GR3 = {"1065:00d0": frozenset({"Graph3.HiResColor", "Graph3.GraphBackground"})}


def test_tpmap_truth_drops_placeholders_dedupes_and_marks_aliases():
    """The three measured shapes: EMS (Dos's `@` on Intr), GRDEMO (Crt.@init twice: the
    zero-length DOS segment's `@` on Crt's own) and GR3DEMO (HiResColor/GraphBackground,
    a listed alias)."""
    from tpfidb.heldout import tpmap_truth
    rows = [_n("10d6:0000", "Intr", "Dos"), _n("10d6:0000", "@init", "Dos"),
            _n("1702:0000", "@init", "Crt"), _n("1702:0000", "@init", "Crt"),
            _n("1065:00d0", "HiResColor", "Graph3"), _n("1065:00d0", "GraphBackground", "Graph3"),
            _n("1065:00e0", "Plot", "Graph3"), _n("1000:0010", "Tiered", "System", "exact")]
    kept, dropped = tpmap_truth(rows, GR3)
    assert kept == [_n("10d6:0000", "Intr", "Dos"), _n("1702:0000", "@init", "Crt"),
                    _n("1065:00d0", "HiResColor", "Graph3", "tpmap-alias"),
                    _n("1065:00d0", "GraphBackground", "Graph3", "tpmap-alias"),
                    _n("1065:00e0", "Plot", "Graph3"), _n("1000:0010", "Tiered", "System", "exact")]
    assert dropped == ["1702:0000 Crt.@init: exact duplicate",
                       "10d6:0000 Dos.@init: TPMAP placeholder on Intr"]


def test_tpmap_truth_leaves_rows_without_duplicates_and_two_unit_clashes_alone():
    """No duplicate address: the rows come back unchanged. Two units at one address are not
    an alias: left as they are, so the scorer (validate) refuses them."""
    from tpfidb.heldout import tpmap_truth
    plain = [_n("1000:0000", "A", "Crt"), _n("1000:0010", "@init", "Crt")]
    assert tpmap_truth(plain, {}) == (plain, [])
    clash = [_n("1000:0000", "A", "Crt"), _n("1000:0000", "B", "Dos")]
    assert tpmap_truth(clash, {}) == (clash, [])


def test_tpmap_truth_refuses_an_unlisted_alias():
    """Two names of one unit at one address that the reviewed list does not name raise."""
    import pytest
    from tpfidb.heldout import tpmap_truth
    rows = [_n("1065:00d0", "HiResColor", "Graph3"),
            _n("1065:00d0", "GraphBackground", "Graph3")]
    with pytest.raises(ValueError, match="1065:00d0: .*no alias there"):
        tpmap_truth(rows, {})
    with pytest.raises(ValueError, match="1065:00d0: .*no alias there"):
        tpmap_truth(rows, {"1065:00e0": GR3["1065:00d0"]})


def test_tpmap_truth_refuses_a_listed_alias_the_rows_do_not_show():
    """Listed names that differ from the rows', a non-tpmap row, and a listed address with
    no such rows all raise."""
    import pytest
    from tpfidb.heldout import tpmap_truth
    other = [_n("1065:00d0", "HiResColor", "Graph3"), _n("1065:00d0", "Palette", "Graph3")]
    with pytest.raises(ValueError, match="not the listed alias"):
        tpmap_truth(other, GR3)
    mixed = [_n("1065:00d0", "HiResColor", "Graph3"),
             _n("1065:00d0", "GraphBackground", "Graph3", "rtlsrc")]
    with pytest.raises(ValueError, match="not the listed alias"):
        tpmap_truth(mixed, GR3)
    with pytest.raises(ValueError, match="listed aliases not found in the rows: 1065:00d0"):
        tpmap_truth([_n("1065:00d0", "HiResColor", "Graph3")], GR3)


def _alias_csv(path, *rows):
    path.write_text("program,address,names,reason\n" + "".join(r + "\n" for r in rows))
    return path


def test_read_aliases(tmp_path):
    import pytest
    from tpfidb.heldout import read_aliases
    ok = _alias_csv(tmp_path / "a.csv",
                    "gr3demo,1065:00d0,Graph3.HiResColor;Graph3.GraphBackground,one routine")
    assert read_aliases(ok) == {"GR3DEMO": GR3}
    for bad, msg in [("GR3DEMO,1065:00d0,Graph3.HiResColor,one", "two or more distinct"),
                     ("GR3DEMO,1065:00d0,Graph3.A;Crt.B,one", "one unit"),
                     ("GR3DEMO,1065:00d0,A;B,one", "Unit.Name"),
                     ("GR3DEMO,1065:00d0,Graph3.A;Graph3.B,", "needs a reason"),
                     ("GR3DEMO,1065:00d0,Graph3.A;Graph3.B,one,two", "expected 4 fields")]:
        with pytest.raises(ValueError, match=msg):
            read_aliases(_alias_csv(tmp_path / "b.csv", bad))
    twice = _alias_csv(tmp_path / "c.csv", "GR3DEMO,1065:00d0,Graph3.A;Graph3.B,one",
                       "GR3DEMO,1065:00d0,Graph3.C;Graph3.D,two")
    with pytest.raises(ValueError, match="listed twice"):
        read_aliases(twice)


def test_shipped_alias_list_is_the_one_reviewed_case():
    from pathlib import Path
    from tpfidb.heldout import read_aliases
    p = Path(__file__).resolve().parent.parent / "data" / "inputs" / "tpmap-aliases.csv"
    assert read_aliases(p) == {"GR3DEMO": GR3}


def _truth_cli(tmp_path, rows, *args):
    import subprocess
    from pathlib import Path
    from tpfidb.names import write_names
    src, out = tmp_path / "t.csv", tmp_path / "TRUTH.csv"
    write_names(rows, src)
    script = Path(__file__).resolve().parent.parent / "scripts" / "tpheldout"
    r = subprocess.run([str(script), "truth", *args, str(src), str(out)],
                       capture_output=True, text=True)
    return r, out


def test_tpheldout_truth_cli(tmp_path):
    from tpfidb.names import read_names
    rows = [_n("10d6:0000", "Intr", "Dos"), _n("10d6:0000", "@init", "Dos")]
    r, out = _truth_cli(tmp_path, rows, "--program", "EMS")
    assert r.returncode == 0, r.stderr
    assert read_names(out) == [_n("10d6:0000", "Intr", "Dos")]
    assert r.stdout.splitlines() == ["dropped 10d6:0000 Dos.@init: TPMAP placeholder on Intr",
                                     f"TRUTH {out}: 1 rows (1 dropped)"]


def test_tpheldout_truth_cli_aliases(tmp_path):
    """The shipped list marks GR3DEMO's alias; the same rows under another program, or with
    an empty list, are exit 1 and write nothing."""
    from tpfidb.names import read_names
    rows = [_n("1065:00d0", "HiResColor", "Graph3"),
            _n("1065:00d0", "GraphBackground", "Graph3")]
    r, out = _truth_cli(tmp_path, rows, "--program", "GR3DEMO")
    assert r.returncode == 0, r.stderr
    assert [x.source for x in read_names(out, truth=True)] == ["tpmap-alias", "tpmap-alias"]
    out.unlink()
    r, out = _truth_cli(tmp_path, rows, "--program", "GRDEMO")
    assert r.returncode == 1 and "no alias there" in r.stderr and not out.exists()
    empty = _alias_csv(tmp_path / "none.csv")
    r, out = _truth_cli(tmp_path, rows, "--program", "GR3DEMO", "--aliases", str(empty))
    assert r.returncode == 1 and "no alias there" in r.stderr and not out.exists()
    r, _ = _truth_cli(tmp_path, rows)
    assert r.returncode == 2
