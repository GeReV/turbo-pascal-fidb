import os
import subprocess
from pathlib import Path

import pytest

from tpfidb import dosrun, unarc

ROOT = Path(__file__).resolve().parent.parent
TPUNARC = ROOT / "scripts" / "tpunarc"
REAL55 = ROOT / "local" / "round2" / "x55a"
DOSBOX = Path(os.environ.get("TPFIDB_DOSBOX", dosrun.DEFAULT_DOSBOX))

# Synthetic listing in the measured UNPACK /V layout (names and numbers invented).
HDR = "Filename\xc3\xc4\xc4\xb4Length\xc3\xb4 Method     Size   Ratio    Date      Time    CRC"
SEP = "--------\xc3\xc4\xc4\xb4------\xc3\xb4 ------    ------  -----    ----      ----    ---"


def _listing(members: list[tuple[str, int]], count: int | None = None,
             total: int | None = None, crcs: dict[str, int] | None = None) -> str:
    crcs = crcs or {}
    lines = ["", "Reading: X.ARC", "", HDR, SEP]
    for name, n in members:
        crc = crcs.get(name, 0x1A2B)
        lines.append(f"{name:<12}{n:>10}  Squashed    {n // 2:>5}   50%   05-02-89  05:50:00  "
                     f"{crc:04X}")
    cnt = len(members) if count is None else count
    tot = sum(n for _, n in members) if total is None else total
    lines.append("-----           ------             ------  -----")
    lines.append(f"{cnt:04d}            {tot:>6}             {tot // 2:>6}   50%")
    lines.append("")
    return "\r\n".join(lines)


def _test_out(names: list[str], bad: dict[str, str] | None = None) -> str:
    bad = bad or {}
    lines = ["", "Reading: X.ARC"]
    for n in names:
        lines.append(f"Testing: {n:<12} {bad.get(n, 'Ok')}")
    lines.append("")
    return "\r\n".join(lines)


def test_parse_listing():
    text = _listing([("HELPME!.DOC", 123), ("A.PAS", 7), ("BIGFILE.EXE", 99999)])
    assert unarc.parse_listing(text) == [("HELPME!.DOC", 123), ("A.PAS", 7), ("BIGFILE.EXE", 99999)]


def test_arc_crc16_known_vector():
    # CRC-16/ARC check value for "123456789" (reflected 0x8005, init 0).
    assert unarc.arc_crc16(b"123456789") == 0xBB3D
    assert unarc.arc_crc16(b"") == 0


def test_parse_listing_crcs():
    text = _listing([("A.PAS", 7), ("B.PAS", 8)], crcs={"A.PAS": 0x00FF, "B.PAS": 0xBEEF})
    assert unarc.parse_listing_crcs(text) == {"A.PAS": 0x00FF, "B.PAS": 0xBEEF}


def test_parse_listing_bad_total_raises():
    with pytest.raises(unarc.UnarcError):
        unarc.parse_listing(_listing([("A.PAS", 7), ("B.PAS", 8)], count=3))
    with pytest.raises(unarc.UnarcError):
        unarc.parse_listing(_listing([("A.PAS", 7), ("B.PAS", 8)], total=16))
    with pytest.raises(unarc.UnarcError):  # no total line at all
        unarc.parse_listing("\r\n".join(_listing([("A.PAS", 7)]).split("\r\n")[:6]))


def test_parse_test_reports_crc_failure():
    text = _test_out(["A.PAS", "HELPME!.DOC", "C.EXE"], bad={"HELPME!.DOC": "fails CRC"})
    text += "Error: something broke\r\n"
    ok, fails = unarc.parse_test(text)
    assert ok == {"A.PAS", "C.EXE"}
    assert len(fails) == 2
    assert any("HELPME!.DOC" in f and "fails CRC" in f for f in fails)
    assert any(f.startswith("Error") for f in fails)


def _fake_run(members: list[tuple[str, int]], written: dict[str, int], test_bad=None,
              corrupt: frozenset[str] = frozenset()):
    """A dosrun.run_dos stand-in: writes LIST/TEST and the OUT files as UNPACK would.

    A listed member's content is b"x" * length, and LIST carries its true CRC; a name in
    `corrupt` is written with the right length but different bytes."""
    crcs = {name: unarc.arc_crc16(b"x" * n) for name, n in members}

    def run(drive_c, commands, timeout_s=120, **_kw):
        d = Path(drive_c)
        assert " " not in str(d)
        assert (d / "X.ARC").is_file() and (d / "UNPACK.COM").is_file()
        assert commands == unarc.RECIPE
        (d / "LIST.TXT").write_bytes(_listing(members, crcs=crcs).encode("latin-1"))
        (d / "TEST.TXT").write_bytes(_test_out([n for n, _ in members], test_bad).encode())
        (d / "OUT").mkdir()
        for name, n in written.items():
            fill = b"y" if name in corrupt else b"x"
            (d / "OUT" / name).write_bytes(fill * n)
        (d / "LOG.TXT").write_bytes(b"")
        return dosrun.DosResult(0, "")

    return run


def _inputs(tmp_path: Path) -> tuple[Path, Path]:
    arc = tmp_path / "in" / "S.ARC"
    arc.parent.mkdir()
    arc.write_bytes(b"arc")
    com = tmp_path / "in" / "UNPACK.COM"
    com.write_bytes(b"com")
    return arc, com


def test_unarc_ok(tmp_path, monkeypatch):
    members = [("HELPME!.DOC", 5), ("A.PAS", 3)]
    monkeypatch.setattr(dosrun, "run_dos", _fake_run(members, dict(members)))
    arc, com = _inputs(tmp_path)
    out = tmp_path / "out"
    assert unarc.unarc(arc, com, out) == members
    assert sorted(p.name for p in out.iterdir()) == ["A.PAS", "HELPME!.DOC"]
    assert (out / "HELPME!.DOC").stat().st_size == 5


def test_unarc_rejects_size_mismatch(tmp_path, monkeypatch):
    members = [("A.PAS", 3), ("B.PAS", 4)]
    monkeypatch.setattr(dosrun, "run_dos", _fake_run(members, {"A.PAS": 3, "B.PAS": 5}))
    arc, com = _inputs(tmp_path)
    out = tmp_path / "out"
    with pytest.raises(unarc.UnarcError, match="B.PAS"):
        unarc.unarc(arc, com, out)
    assert not out.exists()


def test_unarc_rejects_crc_mismatch(tmp_path, monkeypatch):
    members = [("A.PAS", 3), ("HELPME!.DOC", 4)]
    monkeypatch.setattr(dosrun, "run_dos",
                        _fake_run(members, dict(members), corrupt=frozenset({"HELPME!.DOC"})))
    arc, com = _inputs(tmp_path)
    out = tmp_path / "out"
    with pytest.raises(unarc.UnarcError, match=r"HELPME!\.DOC has CRC"):
        unarc.unarc(arc, com, out)
    assert not out.exists()


def test_unarc_rejects_extra_file(tmp_path, monkeypatch):
    members = [("A.PAS", 3)]
    monkeypatch.setattr(dosrun, "run_dos", _fake_run(members, {"A.PAS": 3, "EXTRA": 1}))
    arc, com = _inputs(tmp_path)
    out = tmp_path / "out"
    with pytest.raises(unarc.UnarcError, match="EXTRA"):
        unarc.unarc(arc, com, out)
    assert not out.exists()


def test_unarc_rejects_test_failure(tmp_path, monkeypatch):
    members = [("A.PAS", 3)]
    monkeypatch.setattr(dosrun, "run_dos",
                        _fake_run(members, dict(members), test_bad={"A.PAS": "fails CRC"}))
    arc, com = _inputs(tmp_path)
    with pytest.raises(unarc.UnarcError, match="fails CRC"):
        unarc.unarc(arc, com, tmp_path / "out")


def _from_tree(tmp_path: Path, coms: int) -> Path:
    src = tmp_path / "from"
    for i in range(1, 3):
        (src / "files" / f"Disk {i}").mkdir(parents=True)
    (src / "files" / "Disk 1" / "A.ARC").write_bytes(b"arc")
    for i in range(coms):
        (src / "files" / f"Disk {i + 1}" / "UNPACK.COM").write_bytes(b"com")
    return src


def _cli(*args):
    return subprocess.run([str(TPUNARC), *map(str, args)], capture_output=True, text=True)


def test_tpunarc_refuses_nonempty_out(tmp_path):
    src = _from_tree(tmp_path, 1)
    out = tmp_path / "out"
    out.mkdir()
    (out / "junk").write_bytes(b"x")
    r = _cli("--from", src, "--out", out)
    assert r.returncode == 3, r.stderr
    assert (out / "junk").exists()


def test_tpunarc_two_unpack_com_is_usage_error(tmp_path):
    src = _from_tree(tmp_path, 2)
    r = _cli("--from", src, "--out", tmp_path / "out")
    assert r.returncode == 2, r.stderr
    assert "UNPACK.COM" in r.stderr
    assert not (tmp_path / "out").exists()


def test_tpunarc_help():
    r = _cli("--help")
    assert r.returncode == 0 and "--from" in r.stdout


_REAL_DISK1 = REAL55 / "files" / "Borland Turbo Pascal 5.5 (3.5)_Disk1"


@pytest.mark.skipif(not (_REAL_DISK1 / "TOUR.ARC").exists() or not DOSBOX.exists(),
                    reason="Borland input absent")
def test_real_unarc_tour(tmp_path):
    out = tmp_path / "tour"
    members = unarc.unarc(_REAL_DISK1 / "TOUR.ARC", _REAL_DISK1 / "UNPACK.COM", out,
                          timeout_s=150)
    assert members
    assert {p.name: p.stat().st_size for p in out.iterdir()} == dict(members)
