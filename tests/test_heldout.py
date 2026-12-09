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
