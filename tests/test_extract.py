import contextlib
import json
import subprocess
import sys
from pathlib import Path
from unittest import mock

import py7zr
import pytest

from tpfidb import extract

REPO = Path(__file__).resolve().parent.parent
FIX = REPO / "tests" / "fixtures" / "fat12"
CLI = REPO / "scripts" / "extract"


def _run(*args):
    return subprocess.run([str(CLI), *map(str, args)], capture_output=True, text=True)


def _build_7z(path: Path, members: dict[str, bytes], allow_bad: bool = False):
    """Write a .7z. py7zr refuses '../x' and '/x' on write (check_archive_path),
    so for hostile archives that guard is patched out for the write only."""
    guard = mock.patch("py7zr.py7zr.check_archive_path", lambda a: True)
    with guard if allow_bad else contextlib.nullcontext():
        with py7zr.SevenZipFile(path, "w") as z:
            for name, data in members.items():
                z.writestr(data, name)


def test_fixture_roundtrip(tmp_path):
    out = tmp_path / "out"
    listing = extract.extract_archive(FIX / "FIX720.7z", out)
    expected = json.loads((FIX / "EXPECTED.json").read_text())
    got = {k.split("/", 1)[1]: v for k, v in listing.files.items()}
    assert got == expected
    assert listing.skipped == []
    for rel, sha in expected.items():
        assert (out / "files" / "FIX720" / rel).is_file()
    assert (out / "archive" / "FIX720.IMG").is_file()
    on_disk = json.loads((out / "listing.json").read_text())
    assert on_disk["files"] == listing.files


def test_refuses_nonempty_out(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    (out / "junk").write_text("x")
    assert _run(FIX / "FIX720.7z", out).returncode == 3
    assert (out / "junk").read_text() == "x"
    assert not (out / "files").exists()


def test_cli_ok_and_usage(tmp_path):
    out = tmp_path / "out"
    r = _run(FIX / "FIX720.7z", out)
    assert r.returncode == 0, r.stderr
    assert (out / "listing.json").is_file()
    assert _run().returncode == 2
    assert _run(tmp_path / "missing.7z", tmp_path / "o2").returncode == 2


def test_unsupported_format_reports(tmp_path):
    arc = tmp_path / "a.7z"
    _build_7z(arc, {"disk/DISK1.IMD": b"IMD 1.18: 01/01/1992 00:00:00\r\n\x1a" + b"\0" * 600})
    r = _run(arc, tmp_path / "out")
    assert r.returncode == 4
    assert "DISK1.IMD" in r.stderr


def test_hostile_name_refused(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    img = (FIX / "FIX720.IMG").read_bytes()
    arc = tmp_path / "evil.7z"
    _build_7z(
        arc,
        {"../evil.txt": b"pwn", "/abs.txt": b"pwn", "ok/FIX720.IMG": img},
        allow_bad=True,
    )
    # Prove the archive really carries the hostile names (py7zr did not drop them).
    with py7zr.SevenZipFile(arc) as z:
        assert {"../evil.txt", "/abs.txt"} <= set(z.getnames())
    abs_before = Path("/abs.txt").exists()

    out = work / "out"
    listing = extract.extract_archive(arc, out)

    assert {p for p, _ in listing.skipped} >= {"../evil.txt", "/abs.txt"}
    assert not (tmp_path / "evil.txt").exists()
    assert not (work / "evil.txt").exists()
    assert Path("/abs.txt").exists() == abs_before
    assert [p.name for p in work.iterdir()] == ["out"]
    assert any(k.endswith("README.TXT") for k in listing.files)


@pytest.mark.parametrize(
    "name",
    ["../x", "a/../../x", "/x", "C:/x", "C:x", "a\\b", "a/./b/../../..", "", "a\0b", ".."],
)
def test_unsafe_member_names(name):
    assert extract.unsafe_reason(name) is not None


@pytest.mark.parametrize("name", ["a", "a/b.txt", "SUB/DATA.BIN", "a..b/c"])
def test_safe_member_names(name):
    assert extract.unsafe_reason(name) is None
