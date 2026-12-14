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


def test_tpmap_truth_drops_placeholders_dedupes_and_marks_aliases():
    """The three measured shapes: EMS (Dos's `@` on Intr), GRDEMO (Crt.@init twice: the
    zero-length DOS segment's `@` on Crt's own) and GR3DEMO (HiResColor/GraphBackground)."""
    from tpfidb.heldout import tpmap_truth
    rows = [_n("10d6:0000", "Intr", "Dos"), _n("10d6:0000", "@init", "Dos"),
            _n("1702:0000", "@init", "Crt"), _n("1702:0000", "@init", "Crt"),
            _n("1065:00d0", "HiResColor", "Graph3"), _n("1065:00d0", "GraphBackground", "Graph3"),
            _n("1065:00e0", "Plot", "Graph3"), _n("1000:0010", "Tiered", "System", "exact")]
    kept, dropped = tpmap_truth(rows)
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
    assert tpmap_truth(plain) == (plain, [])
    clash = [_n("1000:0000", "A", "Crt"), _n("1000:0000", "B", "Dos")]
    assert tpmap_truth(clash) == (clash, [])


def test_tpheldout_truth_cli(tmp_path):
    import subprocess
    from pathlib import Path
    from tpfidb.names import read_names, write_names
    src, out = tmp_path / "t.csv", tmp_path / "TRUTH.csv"
    write_names([_n("10d6:0000", "Intr", "Dos"), _n("10d6:0000", "@init", "Dos")], src)
    script = Path(__file__).resolve().parent.parent / "scripts" / "tpheldout"
    r = subprocess.run([str(script), "truth", str(src), str(out)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert read_names(out) == [_n("10d6:0000", "Intr", "Dos")]
    assert r.stdout.splitlines() == ["dropped 10d6:0000 Dos.@init: TPMAP placeholder on Intr",
                                     f"TRUTH {out}: 1 rows (1 dropped)"]
