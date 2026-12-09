import csv
import hashlib
import subprocess
import zipfile
from pathlib import Path

import pytest

from tpfidb import install

ROOT = Path(__file__).resolve().parent.parent
REAL60 = ROOT / "local" / "round1" / "tp60-1990"


def _zip(path: Path, members: dict[str, bytes]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in members.items():
            z.writestr(name, data)


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _disks(tmp_path: Path, a: dict, b: dict) -> Path:
    ex = tmp_path / "ex"
    _zip(ex / "files" / "Disk 01" / "ONE.ZIP", a)
    _zip(ex / "files" / "Disk 02" / "TWO.ZIP", b)
    return ex


def test_unzips_every_inner_zip_flat(tmp_path):
    ex = _disks(tmp_path, {"tpc.exe": b"AAA", "sub/x.tpl": b"BBB"}, {"READ.ME": b"CCC"})
    (ex / "files" / "Disk 01" / "README").write_bytes(b"loose")
    out = tmp_path / "out"
    res = install.install_version([ex], out)
    assert res.files == {
        "TPC.EXE": _sha(b"AAA"),
        "X.TPL": _sha(b"BBB"),
        "READ.ME": _sha(b"CCC"),
        "README": _sha(b"loose"),
    }
    assert sorted(p.name for p in out.iterdir() if p.name != "INSTALL.CSV") == [
        "READ.ME", "README", "TPC.EXE", "X.TPL",
    ]
    rows = list(csv.DictReader((out / "INSTALL.CSV").open()))
    assert {r["name"] for r in rows} == set(res.files)
    assert next(r for r in rows if r["name"] == "TPC.EXE")["from"].endswith("ONE.ZIP")


def test_same_name_same_bytes_ok(tmp_path):
    ex = _disks(tmp_path, {"A.TXT": b"same"}, {"a.txt": b"same"})
    res = install.install_version([ex], tmp_path / "out")
    assert res.files == {"A.TXT": _sha(b"same")}


def test_same_name_different_bytes_refused(tmp_path):
    ex = _disks(tmp_path, {"A.TXT": b"one"}, {"a.txt": b"two"})
    with pytest.raises(install.InstallConflict) as e:
        install.install_version([ex], tmp_path / "out")
    assert "ONE.ZIP" in str(e.value) and "TWO.ZIP" in str(e.value)


def test_skip_zip_resolves_conflict(tmp_path):
    ex = _disks(tmp_path, {"A.TXT": b"one"}, {"a.txt": b"two", "B": b"3"})
    res = install.install_version([ex], tmp_path / "out", skip={"two.zip"})
    assert res.files == {"A.TXT": _sha(b"one")}
    r = subprocess.run(
        [str(ROOT / "scripts" / "tpinstall"), "--from", str(ex), "--out", str(tmp_path / "o2"),
         "--skip", "TWO.ZIP"],
        capture_output=True, text=True,
    )
    assert r.returncode == 0, r.stderr
    assert "skipped TWO.ZIP" in r.stderr


def test_out_not_empty_refused(tmp_path):
    ex = _disks(tmp_path, {"A": b"1"}, {"B": b"2"})
    out = tmp_path / "out"
    out.mkdir()
    (out / "junk").write_bytes(b"x")
    with pytest.raises(install.OutputNotEmpty):
        install.install_version([ex], out)
    r = subprocess.run(
        [str(ROOT / "scripts" / "tpinstall"), "--from", str(ex), "--out", str(out)],
        capture_output=True, text=True,
    )
    assert r.returncode == 3, r.stderr


def test_cli_ok(tmp_path):
    ex = _disks(tmp_path, {"A": b"1"}, {"B": b"2"})
    out = tmp_path / "out"
    r = subprocess.run(
        [str(ROOT / "scripts" / "tpinstall"), "--from", str(ex), "--out", str(out)],
        capture_output=True, text=True,
    )
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == f"INSTALLED {out}: 2 files"


def test_unsafe_member_refused(tmp_path):
    ex = _disks(tmp_path, {"../evil": b"1"}, {"B": b"2"})
    with pytest.raises(install.InstallError):
        install.install_version([ex], tmp_path / "out")
    assert not (tmp_path / "evil").exists()


def _loose(ex: Path, disk: str, files: dict[str, bytes]) -> Path:
    d = ex / "files" / disk
    d.mkdir(parents=True, exist_ok=True)
    for name, data in files.items():
        (d / name).write_bytes(data)
    return ex


def test_install_merges_two_from_dirs(tmp_path):
    ex = _disks(tmp_path, {"A": b"1"}, {"B": b"2"})
    arc = _loose(tmp_path / "arc", "TOUR", {"T.EXE": b"3", "A": b"1"})
    out = tmp_path / "out"
    res = install.install_version([ex, arc], out)
    assert res.files == {"A": _sha(b"1"), "B": _sha(b"2"), "T.EXE": _sha(b"3")}
    assert res.sources["T.EXE"] == "TOUR/T.EXE"
    r = subprocess.run(
        [str(ROOT / "scripts" / "tpinstall"), "--from", str(ex), "--from", str(arc),
         "--out", str(tmp_path / "o2")],
        capture_output=True, text=True,
    )
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == f"INSTALLED {tmp_path / 'o2'}: 3 files"


def test_install_conflict_across_from_dirs_is_refused(tmp_path):
    ex = _disks(tmp_path, {"A": b"1"}, {"B": b"2"})
    arc = _loose(tmp_path / "arc", "TOUR", {"A": b"other"})
    out = tmp_path / "out"
    with pytest.raises(install.InstallConflict) as e:
        install.install_version([ex, arc], out)
    assert "ONE.ZIP" in str(e.value) and "TOUR/A" in str(e.value)
    assert not out.exists()


def test_install_same_disk_name_in_two_from_dirs_refused(tmp_path):
    ex = _disks(tmp_path, {"A": b"1"}, {"B": b"2"})
    other = _loose(tmp_path / "other", "Disk 01", {"C": b"3"})
    with pytest.raises(install.InstallError, match="Disk 01"):
        install.install_version([ex, other], tmp_path / "out")


@pytest.mark.skipif(not REAL60.exists(), reason="Borland input absent")
def test_real_tp60(tmp_path):
    res = install.install_version([REAL60], tmp_path / "out")
    assert "TPC.EXE" in res.files and "TURBO.TPL" in res.files
