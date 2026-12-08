import re
from pathlib import Path

from tpfidb.names import NameRow, qualified, read_names, write_names
from tpfidb.owmap import parse_map

FIX = Path(__file__).parent / "fixtures" / "owlib"
LIB_A = {"a_add", "a_neg", "a_sum", "a_fill", "a_classify", "a_mix"}
LIB_B = {"b_inc", "b_sq", "b_max", "b_hash", "b_pick", "b_run"}
ADDR = re.compile(r"^[0-9a-f]{4}:[0-9a-f]{4}$")


def _rows(name):
    return parse_map((FIX / name).read_text(), unit_of=lambda obj: obj.split("__")[0].split(".")[0])


def test_parse_probe_map():
    rows = _rows("PROBE.MAP")
    by_name = {r.name: r for r in rows}
    for n in LIB_A:
        assert by_name[n].unit == "lib_a"
    for n in LIB_B:
        assert by_name[n].unit == "lib_b"
    for n in LIB_A | LIB_B:
        assert ADDR.match(by_name[n].address), by_name[n]
        assert by_name[n].source == "owmap"
    # decoration stripped, C runtime excluded
    assert "a_add_" not in by_name
    assert not any(r.name.startswith("__") for r in rows)
    assert {r.unit for r in rows} == {"probe", "lib_a", "lib_b"}
    # map says lib_a__a_add_TEXT starts at 0000:00df; default load segment is 0x1000
    assert by_name["a_add"].address == "1000:00df"


def test_load_seg_is_a_parameter():
    text = (FIX / "PROBE.MAP").read_text()
    rows = parse_map(text, unit_of=lambda o: o.split(".")[0], load_seg=0x2000)
    assert {r.name: r for r in rows}["a_add"].address == "2000:00df"


def test_parse_held_map_has_own_functions():
    rows = _rows("HELD.MAP")
    names = {r.name: r for r in rows}
    for n in ("held_scale", "held_total", "held_twice"):
        assert names[n].unit == "held"
    lib = {r.name for r in rows if r.unit in ("lib_a", "lib_b")}
    assert lib == {"a_add", "a_neg", "a_sum", "a_fill", "a_classify", "b_inc", "b_sq", "b_max"}
    assert len([r for r in rows if r.unit in ("lib_a", "lib_b")]) == 8
    for n in ("a_mix", "b_hash", "b_pick", "b_run"):
        assert n not in names


def test_default_unit_of_and_own_libs():
    rows = parse_map((FIX / "PROBE.MAP").read_text())
    assert {r.unit for r in rows} == {"probe", "lib_a", "lib_b"}
    # naming no own library excludes the fixture library too
    rows = parse_map((FIX / "PROBE.MAP").read_text(), own_libs=())
    assert {r.unit for r in rows} == {"probe"}


def test_qualified_name():
    row = NameRow("1000:00df", "a_add", "lib_a", "owmap")
    assert qualified(row) == "lib_a.a_add"


def test_same_name_two_units_kept_apart():
    text = (
        "Segments\n\nSegment                Class          Group          Address         Size\n"
        "=======                =====          =====          =======         ====\n\n"
        "x_TEXT                 CODE           AUTO           0000:0000       00000020\n"
        "y_TEXT                 CODE           AUTO           0000:0020       00000020\n\n"
        "Address        Symbol\n=======        ======\n\n"
        "Module: x.o(x.o)\n0000:0000      dup_\n"
        "Module: y.o(y.o)\n0000:0020      dup_\n"
    )
    rows = parse_map(text, unit_of=lambda o: o.split(".")[0])
    assert [(r.name, r.unit) for r in rows] == [("dup", "x"), ("dup", "y")]
    assert len({qualified(r) for r in rows}) == 2


def test_csv_roundtrip_and_header(tmp_path):
    rows = _rows("PROBE.MAP")
    p = tmp_path / "n.csv"
    write_names(rows, p)
    assert p.read_text().splitlines()[0] == "address,name,unit,source"
    assert read_names(p) == rows
