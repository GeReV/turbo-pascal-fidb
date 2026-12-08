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


def _img(strip_signature=False):
    img = bytearray((FIX / "FIX720.IMG").read_bytes())
    assert img[510:512] == b"\x55\xaa"
    if strip_signature:
        img[510:512] = b"\0\0"
    return bytes(img)


def test_fat_image_without_signature_is_accepted(tmp_path):
    arc = tmp_path / "a.7z"
    _build_7z(arc, {"NOSIG.IMG": _img(strip_signature=True)})
    listing = extract.extract_archive(arc, tmp_path / "out")
    assert any(k.startswith("NOSIG/") and k.endswith("README.TXT") for k in listing.files)
    assert listing.skipped == []


def test_garbage_without_signature_is_not_an_image(tmp_path):
    arc = tmp_path / "a.7z"
    _build_7z(arc, {"JUNK.BIN": b"\x01" * 2048, "FIX720.IMG": _img()})
    listing = extract.extract_archive(arc, tmp_path / "out")
    assert ("JUNK.BIN", "not a recognised disk image") in listing.skipped


def test_every_non_image_member_is_listed_as_skipped(tmp_path):
    inner = tmp_path / "inner.7z"
    _build_7z(inner, {"x.txt": b"x"})
    arc = tmp_path / "a.7z"
    _build_7z(arc, {
        "FIX720.IMG": _img(),
        "docs/NOTES.TXT": b"hello",
        "tiny": b"",
        "inner.7z": inner.read_bytes(),
        "bundle.zip": b"PK\x03\x04" + b"\0" * 600,
    })
    out = tmp_path / "out"
    listing = extract.extract_archive(arc, out)
    skipped = dict(listing.skipped)
    assert skipped["docs/NOTES.TXT"] == "not a recognised disk image"
    assert skipped["tiny"] == "not a recognised disk image"
    assert skipped["inner.7z"] == "nested archive (not extracted)"
    assert skipped["bundle.zip"] == "nested archive (not extracted)"
    assert "FIX720.IMG" not in skipped
    on_disk = json.loads((out / "listing.json").read_text())
    assert dict(map(tuple, on_disk["skipped"])) == skipped


def test_same_named_images_in_different_dirs_both_extracted(tmp_path):
    arc = tmp_path / "a.7z"
    _build_7z(arc, {"DISK1/DISK.IMG": _img(), "DISK2/DISK.IMG": _img()})
    out = tmp_path / "out"
    listing = extract.extract_archive(arc, out)
    assert listing.skipped == []
    for stem in ("DISK1_DISK", "DISK2_DISK"):
        assert (out / "files" / stem / "README.TXT").is_file()
        assert any(k.startswith(stem + "/") for k in listing.files)


def test_stem_collision_is_skipped_with_reason(tmp_path):
    arc = tmp_path / "a.7z"
    _build_7z(arc, {"A_B/C.IMG": _img(), "A/B_C.IMG": _img()})
    listing = extract.extract_archive(arc, tmp_path / "out")
    assert len(listing.skipped) == 1 and "collides" in listing.skipped[0][1]


def test_cli_prints_skipped_members(tmp_path):
    arc = tmp_path / "a.7z"
    _build_7z(arc, {"FIX720.IMG": _img(), "NOTES.TXT": b"hi"})
    r = _run(arc, tmp_path / "out")
    assert r.returncode == 0
    assert "skipped NOTES.TXT: not a recognised disk image" in r.stderr


def test_cli_nothing_extracted_is_nonzero(tmp_path):
    arc = tmp_path / "a.7z"
    _build_7z(arc, {"NOTES.TXT": b"hi"})
    r = _run(arc, tmp_path / "out")
    assert r.returncode == 5
    assert "NOTES.TXT" in r.stderr and "nothing extracted" in r.stderr
    assert (tmp_path / "out" / "listing.json").is_file()


# --- fallbacks: top-level zip, libarchive for BCJ2 .7z, size cap ---

def _build_zip(path: Path, members: dict[str, bytes]):
    import zipfile

    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as z:
        for name, data in members.items():
            z.writestr(zipfile.ZipInfo(name), data)


def test_zip_top_level_with_image(tmp_path):
    img = (FIX / "FIX720.IMG").read_bytes()
    arc = tmp_path / "rtl.zip"
    _build_zip(arc, {"DISK01.IMA": img})
    out = tmp_path / "out"
    listing = extract.extract_archive(arc, out)
    expected = json.loads((FIX / "EXPECTED.json").read_text())
    assert {k.split("/", 1)[1]: v for k, v in listing.files.items()} == expected
    assert all(k.startswith("DISK01/") for k in listing.files)
    assert (out / "archive" / "DISK01.IMA").is_file()


def test_zip_hostile_member_skipped(tmp_path):
    img = (FIX / "FIX720.IMG").read_bytes()
    arc = tmp_path / "evil.zip"
    _build_zip(arc, {"../evil": b"pwn", "/abs.txt": b"pwn", "ok/FIX720.IMG": img})
    out = tmp_path / "out"
    listing = extract.extract_archive(arc, out)
    skipped = dict(listing.skipped)
    assert skipped["../evil"]
    assert "/abs.txt" in skipped
    assert not (tmp_path / "evil").exists()
    assert not (out / "evil").exists()
    assert listing.files


def test_zip_escape_reason_text(tmp_path):
    arc = tmp_path / "e.zip"
    _build_zip(arc, {"a/../../evil": b"x"})
    listing = extract.extract_archive(arc, tmp_path / "out")
    assert not (tmp_path / "evil").exists()
    assert listing.skipped and listing.skipped[0][0] == "a/../../evil"


def test_zip_glob_name_is_literal(tmp_path):
    arc = tmp_path / "g.zip"
    # "[a]x" is a skipped-free safe name; as a glob it would also match "ax", which is
    # unsafe-listed only if we ask for it. Make "ax" a member that must NOT be extracted:
    # a leading-dash name is refused, and "-[a]" as a pattern would not matter, so instead use
    # "*" (safe, extracted) with a refused sibling "../zz" that the glob "*" would match.
    _build_zip(arc, {"*": b"x", "[a]x": b"y", "ax": b"z", "../zz": b"bad"})
    listing = extract.extract_archive(arc, tmp_path / "out")
    arcdir = tmp_path / "out" / "archive"
    assert (arcdir / "*").read_bytes() == b"x"
    assert (arcdir / "[a]x").read_bytes() == b"y"
    assert (arcdir / "ax").read_bytes() == b"z"
    assert not (tmp_path / "zz").exists()
    assert not (arcdir / "zz").exists()
    assert "../zz" in dict(listing.skipped)


def test_zip_glob_does_not_pull_in_unrequested_member(tmp_path):
    arc = tmp_path / "g2.zip"
    # "-x" is refused (leading dash) so it is not requested; "?x" is safe. Unescaped, the
    # pattern "?x" would also match "-x".
    _build_zip(arc, {"?x": b"1", "-x": b"2"})
    listing = extract.extract_archive(arc, tmp_path / "out")
    arcdir = tmp_path / "out" / "archive"
    assert (arcdir / "?x").is_file()
    assert not (arcdir / "-x").exists()
    assert dict(listing.skipped)["-x"] == "leading dash"


def test_libarchive_fallback(tmp_path):
    img = (FIX / "FIX720.IMG").read_bytes()
    arc = tmp_path / "a.7z"
    _build_7z(arc, {"Disk01/DISK.IMG": img})
    real = py7zr.SevenZipFile
    calls = []

    class Boom:
        def __init__(self, *a, **k):
            calls.append(1)
            raise py7zr.exceptions.UnsupportedCompressionMethodError(b"\x03", "BCJ2")

    with mock.patch("py7zr.SevenZipFile", Boom):
        listing = extract.extract_archive(arc, tmp_path / "out")
    assert calls
    assert real is py7zr.SevenZipFile
    expected = json.loads((FIX / "EXPECTED.json").read_text())
    assert {k.split("/", 1)[1]: v for k, v in listing.files.items()} == expected
    assert all(k.startswith("Disk01_DISK/") for k in listing.files)


def test_libarchive_skips_hostile(tmp_path):
    arc = tmp_path / "h.7z"
    _build_7z(arc, {"../evil": b"pwn", "ok.txt": b"hi"}, allow_bad=True)
    with mock.patch("py7zr.SevenZipFile", side_effect=py7zr.exceptions.UnsupportedCompressionMethodError(b"\x03", "BCJ2")):
        listing = extract.extract_archive(arc, tmp_path / "out")
    skipped = dict(listing.skipped)
    assert "../evil" in skipped
    assert not (tmp_path / "evil").exists()
    assert skipped["ok.txt"] == "not a recognised disk image"


def test_size_cap_zip(tmp_path, monkeypatch):
    arc = tmp_path / "big.zip"
    _build_zip(arc, {"a.bin": b"\0" * 5000})
    monkeypatch.setattr(extract, "MAX_TOTAL_BYTES", 1000)
    with pytest.raises(extract.TooLarge):
        extract.extract_archive(arc, tmp_path / "out")


def test_size_cap_7z(tmp_path, monkeypatch):
    arc = tmp_path / "big.7z"
    _build_7z(arc, {"a.bin": b"\0" * 5000})
    monkeypatch.setattr(extract, "MAX_TOTAL_BYTES", 1000)
    with pytest.raises(extract.TooLarge):
        extract.extract_archive(arc, tmp_path / "out")


def test_size_cap_exit_code_6_cli(tmp_path):
    import zipfile

    arc = tmp_path / "bomb.zip"
    with zipfile.ZipFile(arc, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("zeros.bin", b"\0" * (65 << 20))
    out = tmp_path / "out"
    r = _run(arc, out)
    assert r.returncode == 6, r.stderr
    assert not (out / "archive" / "zeros.bin").exists()


def test_libarchive_duplicate_member_is_extract_error(tmp_path):
    arc = tmp_path / "d.7z"
    _build_7z(arc, {"a.txt": b"1"})
    # a second entry with the same name, as a hand-built archive would carry
    import libarchive

    class E:
        isdir = False
        issym = False
        islnk = False
        isreg = True
        pathname = "a.txt"
        size = 1

        def get_blocks(self):
            return iter([b"1"])

    class R:
        def __enter__(self):
            return [E(), E()]

        def __exit__(self, *a):
            return False

    with mock.patch.object(libarchive, "file_reader", lambda p: R()):
        with mock.patch("py7zr.SevenZipFile", side_effect=py7zr.exceptions.UnsupportedCompressionMethodError(b"\x03", "BCJ2")):
            with pytest.raises(extract.ExtractError):
                extract.extract_archive(arc, tmp_path / "out")


def test_zip_unzip_warning_missing_member_is_extract_error(tmp_path):
    arc = tmp_path / "w.zip"
    _build_zip(arc, {"a.txt": b"1"})
    real = extract._unzip

    def fake(args):
        if "-qq" in args:
            return subprocess.CompletedProcess(args, 1, "", "warning")
        return real(args)

    with mock.patch.object(extract, "_unzip", fake):
        with pytest.raises(extract.ExtractError):
            extract.extract_archive(arc, tmp_path / "out")


TP70 = Path.home() / "workspace/TurboPascal/Borland Turbo Pascal 7.0 (1992) (3.5-720k).7z"


@pytest.mark.skipif(not TP70.is_file(), reason="Borland 7.0 archive absent")
def test_real_tp70_archive(tmp_path):
    out = tmp_path / "out"
    listing = extract.extract_archive(TP70, out)
    # the real archive wraps its images in a top-level directory, which the stem keeps
    stem = "Borland Turbo Pascal 7.0 (1992) (3.5-720k)_Disk01"
    assert (out / "files" / stem / "TPC.ZIP").is_file()
    assert f"{stem}/TPC.ZIP" in listing.files
    assert len(listing.files) >= 30
