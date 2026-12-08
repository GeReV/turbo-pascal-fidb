"""scripts/round1-build: refusals that must happen before any work (no Ghidra, no DOSBox)."""
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "round1-build"


def _run(*args):
    return subprocess.run([str(SCRIPT), *map(str, args)], capture_output=True, text=True,
                          timeout=60)


def test_round1_build_refuses_existing_out(tmp_path):
    db = tmp_path / "turbo-pascal-real-mode.fidb"
    db.write_bytes(b"old")
    work = tmp_path / "work"
    r = _run("--db", db, "--work", work, "--project", tmp_path / "gh" / "tpfid")
    assert r.returncode == 3, r.stdout + r.stderr
    assert "already exists" in r.stderr
    assert db.read_bytes() == b"old"
    assert not work.exists() and not (tmp_path / "gh").exists()  # refused before any work


def test_round1_build_refuses_stale_scores(tmp_path):
    work = tmp_path / "work"
    (work / "score").mkdir(parents=True)
    r = _run("--db", tmp_path / "x.fidb", "--work", work, "--project", tmp_path / "gh" / "tpfid")
    assert r.returncode == 3 and "score" in r.stderr
    assert not (tmp_path / "x.fidb").exists()


def test_round1_build_usage():
    assert _run("--bogus").returncode == 2
    r = _run("--help")
    assert r.returncode == 0 and "round1-build" in r.stdout


def test_round1_build_refuses_changed_reviewed_names(tmp_path):
    """WORK/lib built with other reviewed 7.x names (WORK/names.fp) -> exit 3 before any work."""
    import pytest
    if not (ROOT / "local" / "tp" / "70" / "TURBO.TPL").exists() \
            or not (ROOT / "local" / "build" / "70" / "OVERLAP" / "NAMES.csv").exists():
        pytest.skip("Borland input absent")
    work = tmp_path / "work"
    (work / "lib").mkdir(parents=True)
    (work / "names.fp").write_text("70,155,SomethingElse")
    r = _run("--db", tmp_path / "x.fidb", "--work", work, "--project", tmp_path / "gh" / "tpfid")
    assert r.returncode == 3, r.stdout + r.stderr
    assert "reviewed 7.x names" in r.stderr
    assert not (tmp_path / "gh").exists() and not (tmp_path / "x.fidb").exists()
