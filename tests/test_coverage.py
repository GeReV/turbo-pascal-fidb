import csv
from pathlib import Path

import pytest

from tpfidb.coverage import Coverage, entry_coverage, read_reached
from tpfidb.tpu import Block, Entry, SystemUnit


def _unit(n_entries: int, dummies=()) -> SystemUnit:
    blocks = [Block(index=0, size=4, code=b"\x90\x90\x90\xcb", fixups=[])]
    entries = [Entry(index=i, block=None if i in dummies else 0, offset=0)
               for i in range(1, n_entries + 1)]
    return SystemUnit(signature="TPU9", blocks=blocks, entries=entries)


def _entries_csv(path: Path, indexes) -> Path:
    with path.open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["index", "address", "block", "linked_size"])
        for i in indexes:
            w.writerow([i, f"1000:{i:04x}", 0, 4])
    return path


def test_coverage_union(tmp_path):
    a = _entries_csv(tmp_path / "a.csv", [1, 2, 5])
    b = _entries_csv(tmp_path / "b.csv", [2, 3])
    cov = entry_coverage([a, b], _unit(7))
    assert cov == Coverage(reached={1, 2, 3, 5}, total=7, unreached=[4, 6, 7])


def test_coverage_empty_list_reaches_nothing():
    cov = entry_coverage([], _unit(3))
    assert cov.reached == set() and cov.unreached == [1, 2, 3] and cov.total == 3


def test_coverage_dummies_count_in_total_and_unreached(tmp_path):
    # A dummy entry has no code, so no EXE can reach it; it stays in total and unreached.
    a = _entries_csv(tmp_path / "a.csv", [1, 3])
    cov = entry_coverage([a], _unit(3, dummies={2}))
    assert cov.total == 3 and cov.unreached == [2]


def test_coverage_rejects_index_outside_unit(tmp_path):
    a = _entries_csv(tmp_path / "a.csv", [1, 9])
    with pytest.raises(ValueError, match="9"):
        entry_coverage([a], _unit(3))


def test_coverage_rejects_wrong_header(tmp_path):
    p = tmp_path / "bad.csv"
    p.write_text("idx,address\n1,1000:0000\n")
    with pytest.raises(ValueError, match="header"):
        read_reached(p)


def test_render_report_lists_unreached_with_names_and_why(tmp_path):
    from tpfidb.coverage import read_why, render_report

    a = _entries_csv(tmp_path / "a.csv", [1, 2])
    b = _entries_csv(tmp_path / "b.csv", [2])
    unit = _unit(4)
    why_csv = tmp_path / "why.csv"
    why_csv.write_text("slug,index,why\n"
                       "v1,3,needs a 7.0-only switch\n"
                       "v1,*,general note for v1\n"
                       "*,*,note for every version\n"
                       "v2,4,not this version\n")
    why = read_why(why_csv, "v1")
    md = render_report("v1", {"PA": a, "PB": b}, unit, names={3: "Foo"}, why=why)
    assert "**2 of 4**" in md
    assert "| 3 | 0 | Foo | needs a 7.0-only switch |" in md
    assert "| 4 | 0 |  |  |" in md
    assert "general note for v1" in md and "note for every version" in md
    assert "not this version" not in md
    # per-probe table: PA places 2 entries in 1 block; PB adds no block of its own
    assert "| PA | 2 | 1 |" in md and "| PB | 1 | 1 |" in md


def test_render_report_states_names_source(tmp_path):
    from tpfidb.coverage import Why, render_report

    a = _entries_csv(tmp_path / "a.csv", [1])
    note = "Names come from the 7.00 SYSTEM.PAS (byte-identical to 7.01's)."
    md = render_report("701", {"PA": a}, _unit(2), names={2: "Foo"}, why=Why({}, []),
                       names_source=note)
    assert note in md
    md0 = render_report("60-1990", {"PA": a}, _unit(2), names={}, why=Why({}, []))
    assert "Names come from" not in md0
