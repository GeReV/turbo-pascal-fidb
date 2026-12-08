import hashlib
from pathlib import Path

from tpfidb.manifest import ManifestRow, check


def _row(archive, sha, tier=1):
    return ManifestRow(
        archive=archive,
        sha256=sha,
        version="7.0",
        release_date="1992-10-27",
        tier=tier,
        image_formats="img",
    )


def _make(tmp_path: Path, name="a.7z", data=b"hello"):
    (tmp_path / name).write_bytes(data)
    return hashlib.sha256(data).hexdigest()


def test_check_ok(tmp_path):
    sha = _make(tmp_path)
    assert check([_row("a.7z", sha)], tmp_path) == []


def test_check_hash_mismatch(tmp_path):
    _make(tmp_path)
    problems = check([_row("a.7z", "0" * 64)], tmp_path)
    assert len(problems) == 1
    assert "a.7z" in problems[0]


def test_check_missing_file(tmp_path):
    problems = check([_row("gone.7z", "0" * 64)], tmp_path)
    assert len(problems) == 1
    assert "gone.7z" in problems[0]


def test_tier_out_of_range(tmp_path):
    sha = _make(tmp_path)
    problems = check([_row("a.7z", sha, tier=5)], tmp_path)
    assert len(problems) == 1
    assert "tier" in problems[0]
    for t in (1, 2, 3):
        assert check([_row("a.7z", sha, tier=t)], tmp_path) == []


def test_duplicate_archive_row(tmp_path):
    sha = _make(tmp_path)
    problems = check([_row("a.7z", sha), _row("a.7z", sha)], tmp_path)
    assert len(problems) == 1
    assert "a.7z" in problems[0]
    assert "duplicate" in problems[0]
