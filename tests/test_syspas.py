from pathlib import Path

import pytest

from tpfidb.syspas import External, parse_externals

ROOT = Path(__file__).parent.parent
RTL00 = ROOT / "local" / "round1" / "rtl00" / "SYSTEM.PAS"
RTL01 = ROOT / "local" / "round1" / "rtl01" / "SYSTEM.PAS"


def test_ifdef_nesting():
    src = (
        "procedure A; external {X};\r\n"
        "{$IFDEF WINDOWS}\r\n"
        "procedure B; external {Y};\r\n"
        "{$IFDEF MSDOS}\r\nprocedure C; external {Y};\r\n{$ENDIF}\r\n"
        "{$ELSE}\r\n"
        "procedure D; external {Z};\r\n"
        "{$ENDIF}\r\n"
        "{$IFNDEF Windows}\r\nprocedure E; external {W};\r\n{$ENDIF}\r\n"
    )
    got = parse_externals(src, {"MSDOS"})
    assert got == [External(1, "A", "X"), External(2, "D", "Z"), External(3, "E", "W")]


def test_module_comment():
    src = "procedure InitTurbo;\texternal {MAIN/DAPP/WAPP};\n"
    assert parse_externals(src, set()) == [External(1, "InitTurbo", "MAIN/DAPP/WAPP")]


def test_comment_prose_and_multiline_forms():
    src = (
        "{ these external routines\n  external {no} }\n"
        "function F(A: Word;\n  B: Byte): Word; far;\n  external {LONG};\n"
        "procedure P; external 'KERNEL' index $005B;\n"
        "procedure Q; begin end;\n"
    )
    assert parse_externals(src, set()) == [
        External(1, "F", "LONG"),
        External(2, "P", "KERNEL"),
    ]


def test_unbalanced_endif_raises():
    with pytest.raises(ValueError):
        parse_externals("{$ENDIF}\nprocedure A; external {X};\n", set())


def test_unclosed_if_raises():
    with pytest.raises(ValueError):
        parse_externals("{$IFDEF A}\nprocedure A; external {X};\n", {"A"})


def test_unparseable_external_raises():
    with pytest.raises(ValueError):
        parse_externals("procedure A; external;\n", set())


@pytest.mark.skipif(not RTL00.exists(), reason="Borland RTL source not extracted")
def test_real_system_pas():
    got = parse_externals(RTL00.read_bytes().decode("cp437"), {"MSDOS"})
    assert len(got) == 154
    assert [e.index for e in got] == list(range(1, 155))
    assert (got[0].name, got[1].name, got[2].name) == ("InitTurbo", "HaltError", "HaltTurbo")
    assert got[0].module == "MAIN/DAPP/WAPP"
    assert got[149].name == "ValRealC"
    assert RTL01.exists()
    assert parse_externals(RTL01.read_bytes().decode("cp437"), {"MSDOS"}) == got
