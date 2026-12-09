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
        ("1021:0001", "@init", "System"),
        ("1021:0040", "MOVE", "System"),
    ]
    assert any((x.start, x.stop, x.name, x.cls) == (0x80, 0x200, "CRT", "CODE") for x in m.segments)
    assert all(r.source == "tpmap" for r in m.rows)


def test_tp7_style_mixedcase():
    m = parse_tpmap(_fix("tp7.map"))  # also has the doubled Publics header
    assert m.program == "Demo"
    assert [(r.name, r.unit) for r in m.rows] == [
        ("GetDate", "Dos"), ("ClrScr", "Crt"), ("GotoXY", "Crt"),
        ("@init", "System"), ("Move", "System"),
    ]


def test_unknown_unit_keeps_map_spelling():
    m = parse_tpmap(_fix("unknown_unit.map"))
    assert [(r.name, r.unit) for r in m.rows] == [("Foo", "MYUNIT")]


def test_data_publics_dropped():
    m = parse_tpmap(_fix("tp6.map"))
    assert not [r for r in m.rows if r.name in ("EXITPROC", "INPUT")]


def test_at_becomes_init():
    m = parse_tpmap(_fix("tp6.map"))
    assert [r.name for r in m.rows if r.unit == "System"][0] == "@init"
    assert "@" not in {r.name for r in m.rows}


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


def test_cli_writes_names_and_segments(tmp_path):
    out, segs = tmp_path / "n.csv", tmp_path / "s.csv"
    r = subprocess.run([sys.executable, "-I", str(ROOT / "scripts" / "tpmap"), str(FIX / "tp6.map"),
                        str(out), "--segments", str(segs)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert len(read_names(out)) == 5
    assert segs.read_text().splitlines()[:2] == ["start,stop,name,cls", "00000,00040,DEMO,CODE"]


def test_cli_bad_map_exits_1(tmp_path):
    bad = tmp_path / "bad.map"
    bad.write_text("nothing here\n")
    r = subprocess.run([sys.executable, "-I", str(ROOT / "scripts" / "tpmap"), str(bad), str(tmp_path / "o.csv")],
                       capture_output=True, text=True)
    assert r.returncode == 1 and "Publics by Value" in r.stderr


def test_real_tp6_hello():
    p = ROOT / "local/round1/work60/HELLO1.MAP"
    if not p.exists():
        pytest.skip("no real map")
    m = parse_tpmap(p.read_bytes().decode("ascii"))
    # 4 Dos + Crt's @init + 20 Crt routines. The brief said 24 and "ClrScr", but TP6 maps are
    # upper-case (CLRSCR) and keep the spelling; the brief's 24 is a miscount.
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
