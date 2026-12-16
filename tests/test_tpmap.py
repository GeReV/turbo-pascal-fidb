import subprocess
import sys
from pathlib import Path

import pytest

from tpfidb.names import NameRow, read_names
from tpfidb.tpmap import Segment, TpMapError, parse_tpmap

ROOT = Path(__file__).parent.parent
FIX = Path(__file__).parent / "fixtures" / "tpmap"


def _fix(name):
    return (FIX / name).read_bytes().decode("ascii")


def _map(segs, pubs):
    """Build a minimal map: segs are (start, stop, name, cls) strings, pubs are lines."""
    out = [" Start  Stop   Length Name               Class", ""]
    for start, stop, name, cls in segs:
        n = int(stop, 16) - int(start, 16) + 1
        out.append(f" {start}H {stop}H {n:05X}H {name:<18} {cls}")
    out += ["", "  Address         Publics by Value", ""]
    out += [f" {p}" for p in pubs]
    return "\r\n".join(out) + "\r\n"


def test_tp6_style_uppercase():
    text = _map([("00000", "0000F", "PROG", "CODE"), ("00210", "00823", "CRT", "CODE")],
                ["0021:01CC       ClrScr"])
    assert parse_tpmap(text).rows == [NameRow("1021:01cc", "ClrScr", "Crt", "tpmap")]


def test_tp6_fixture_units_and_program():
    m = parse_tpmap(_fix("tp6.map"))
    assert m.program == "DEMO"
    assert [(r.address, r.name, r.unit) for r in m.rows] == [
        ("1005:0000", "GETDATE", "Dos"),
        ("1008:0010", "CLRSCR", "Crt"),
        ("1008:0020", "GOTOXY", "Crt"),
        ("1021:0040", "MOVE", "System"),
    ]
    assert any((x.start, x.stop, x.name, x.cls) == (0x80, 0x200, "CRT", "CODE") for x in m.segments)
    assert all(r.source == "tpmap" for r in m.rows)


def test_tp7_style_mixedcase():
    m = parse_tpmap(_fix("tp7.map"))  # also has the doubled Publics header
    assert m.program == "Demo"
    assert [(r.name, r.unit) for r in m.rows] == [
        ("GetDate", "Dos"), ("ClrScr", "Crt"), ("GotoXY", "Crt"),
        ("Move", "System"),
    ]


def test_unknown_unit_keeps_map_spelling():
    m = parse_tpmap(_fix("unknown_unit.map"))
    assert [(r.name, r.unit) for r in m.rows] == [("Foo", "MYUNIT")]


def test_data_publics_dropped():
    m = parse_tpmap(_fix("tp6.map"))
    assert not [r for r in m.rows if r.name in ("EXITPROC", "INPUT")]


def test_at_becomes_init():
    text = _map([("00000", "0000F", "PROG", "CODE"), ("00210", "00823", "CRT", "CODE")],
                ["0021:0000       @", "0021:01CC       CLRSCR"])
    assert [r.name for r in parse_tpmap(text).rows] == ["@init", "CLRSCR"]


_SYSTEM_AT = _map([("00000", "0000F", "PROG", "CODE"), ("00010", "0004F", "CRT", "CODE"),
                   ("00050", "0008F", "GRAPH", "CODE"), ("00090", "0012F", "SYSTEM", "CODE"),
                   ("00130", "0014F", "DATA", "DATA")],
                  ["0000:0000       @", "0001:0000       @", "0001:0010       CLRSCR",
                   "0005:0000       @", "0009:0000       @", "0009:0010       MOVE"])


def test_system_at_gives_no_row_in_a_tpmap_map():
    """Only a TP 4.0 (TPMAP) map lists System's own `@` (entry 1, InitTurbo); no 5.0-7.01 map
    does. It is not a name row; every other unit's `@` stays `@init`. TPMAP-shaped, synthetic."""
    rows = [(r.address, r.name, r.unit) for r in parse_tpmap(_SYSTEM_AT, tpmap_made=True).rows]
    assert rows == [("1001:0000", "@init", "Crt"), ("1001:0010", "CLRSCR", "Crt"),
                    ("1005:0000", "@init", "Graph"), ("1009:0010", "MOVE", "System")]


def test_system_at_raises_in_any_other_map():
    """The same System `@` in a map TPMAP.EXE did not make is an error, not a dropped row."""
    lineno = _SYSTEM_AT.splitlines().index(" 0009:0000       @") + 1
    with pytest.raises(TpMapError, match=rf"^line {lineno}: System `@` at 0009:0000.*keep its "
                                         r"TPMAP.LOG beside it.*the row is unexpected"):
        parse_tpmap(_SYSTEM_AT)
    with pytest.raises(TpMapError, match=rf"^X/P.MAP: line {lineno}: System `@`"):
        parse_tpmap(_SYSTEM_AT, path=Path("X/P.MAP"))


def test_made_by_tpmap(tmp_path):
    """tpcompile leaves TPMAP.LOG beside a map TPMAP.EXE made (TP 4.0), and only there."""
    from tpfidb.tpmap import made_by_tpmap
    (tmp_path / "P.MAP").write_text("")
    assert not made_by_tpmap(tmp_path / "P.MAP")
    (tmp_path / "TPMAP.LOG").write_text("")
    assert made_by_tpmap(tmp_path / "P.MAP")


@pytest.mark.parametrize("probe", ["OVERLAP", "PROBEUNI"])
def test_tp40_maps_keep_unit_init_but_not_system_at(probe):
    """The real 4.0 maps (scripts/tpprobes 40): System's `@` is listed but gives no row."""
    p = ROOT / "local" / "build" / "40" / probe / f"{probe}.MAP"
    if not p.exists():
        pytest.skip("4.0 probes not built (scripts/tpprobes 40)")
    text = p.read_bytes().decode("ascii")
    sys_seg = next(ln.split()[0] for ln in text.splitlines() if ln.split()[3:4] == ["SYSTEM"])
    assert f"{int(sys_seg[:5], 16) // 16:04X}:0000       @" in text
    from tpfidb.tpmap import made_by_tpmap
    assert made_by_tpmap(p)
    rows = parse_tpmap(text, tpmap_made=True).rows
    assert not [r for r in rows if r.unit == "System"]
    if probe == "PROBEUNI":
        assert sorted(r.unit for r in rows if r.name == "@init") == [
            "Crt", "Dos", "Graph", "Graph3", "Printer", "Turbo3"]


def test_program_segment_excluded():
    m = parse_tpmap(_fix("tp6.map"))
    assert not [r for r in m.rows if r.address.startswith("1000:")]


def test_no_publics_section_raises():
    with pytest.raises(TpMapError, match="Publics by Value"):
        parse_tpmap(" Start  Stop   Length Name               Class\r\n\r\n 00000H 0000FH 00010H P CODE\r\n")


def test_bad_public_line_raises_with_line_number():
    text = _map([("00000", "0000F", "PROG", "CODE"), ("00210", "00823", "CRT", "CODE")],
                ["0021:01CC       ClrScr", "0021:01E6 two words"])
    lineno = text.splitlines().index(" 0021:01E6 two words") + 1
    with pytest.raises(TpMapError, match=rf"line {lineno}\b"):
        parse_tpmap(text)


def test_public_outside_every_segment_raises():
    text = _map([("00000", "0000F", "PROG", "CODE"), ("00210", "00823", "CRT", "CODE")],
                ["0999:0000       Nowhere"])
    with pytest.raises(TpMapError, match="Nowhere"):
        parse_tpmap(text)


def test_no_code_segment_raises():
    with pytest.raises(TpMapError, match="CODE"):
        parse_tpmap(_map([("00000", "0000F", "DATA", "DATA")], []))


def test_real_tp6_hello():
    p = ROOT / "local/round1/work60/HELLO1.MAP"
    if not p.exists():
        pytest.skip("no real map")
    m = parse_tpmap(p.read_bytes().decode("ascii"))
    # 4 Dos + Crt's @init + 20 Crt routines. TP6 maps are upper-case (CLRSCR) and keep the
    # spelling.
    assert len(m.rows) == 25
    assert ("1021:01c0", "CLRSCR", "Crt") in {(r.address, r.name, r.unit) for r in m.rows}


def test_real_tp7_hello():
    p = ROOT / "local/round1/work70/HELLO7.MAP"
    if not p.exists():
        pytest.skip("no real map")
    m = parse_tpmap(p.read_bytes().decode("ascii"))
    assert ("1021:0177", "TextMode") in {(r.address, r.name) for r in m.rows}


def test_zero_length_segment_owns_no_public():
    """A unit that links no code gets a zero-length segment starting at the next unit's first
    byte (BGIDEMO: 07460H 07460H 00000H DOS, then CRT at 07460H). The public there is Crt's."""
    text = "\r\n".join([
        " Start  Stop   Length Name               Class", "",
        " 00000H 0000FH 00010H PROG               CODE",
        " 00210H 00210H 00000H DOS                CODE",
        " 00210H 00823H 00614H CRT                CODE", "",
        "  Address         Publics by Value", "",
        " 0021:0000       @",
        " 0021:01CC       ClrScr"]) + "\r\n"
    rows = parse_tpmap(text).rows
    assert [(r.address, r.name, r.unit) for r in rows] == [
        ("1021:0000", "@init", "Crt"), ("1021:01cc", "ClrScr", "Crt")]
