"""scripts/tpprobes: slug validation (no DOSBox, no Borland files needed)."""
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "tpprobes"


def _run(*args):
    return subprocess.run([str(SCRIPT), *map(str, args)], capture_output=True, text=True,
                          timeout=60)


def test_tpprobes_accepts_60_1991(tmp_path):
    """A known slug with no install reaches the 'no TP install' check, not the slug check.

    Runs a copy of the script in an empty tree, so a real local/tp/60-1991 cannot matter.
    """
    (tmp_path / "scripts").mkdir()
    (tmp_path / "local" / "tp").mkdir(parents=True)
    copy = tmp_path / "scripts" / "tpprobes"
    copy.write_bytes(SCRIPT.read_bytes())
    copy.chmod(0o755)
    r = subprocess.run([str(copy), "60-1991"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 2
    assert "unknown version slug" not in r.stderr
    assert "no TP install" in r.stderr


def test_tpprobes_rejects_unknown_slug():
    r = _run("59")
    assert r.returncode == 2
    assert "unknown version slug" in r.stderr


def test_tpprobes_accepts_55(tmp_path):
    """Slug 55 reaches the 'no TP install' check, not the slug check (empty tree copy)."""
    (tmp_path / "scripts").mkdir()
    (tmp_path / "local" / "tp").mkdir(parents=True)
    copy = tmp_path / "scripts" / "tpprobes"
    copy.write_bytes(SCRIPT.read_bytes())
    copy.chmod(0o755)
    r = subprocess.run([str(copy), "55"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 2
    assert "unknown version slug" not in r.stderr
    assert "no TP install" in r.stderr


def test_tpprobes_55_skips_probetv():
    """5.5 has no Turbo Vision: PROBETV and PROBETVX are 55's two skips."""
    r = _run("--skips", "55")
    assert r.returncode == 0, r.stderr
    assert r.stdout.splitlines() == ["SKIP 55 PROBETV: no Turbo Vision in TP 5.5",
                                     "SKIP 55 PROBETVX: no Turbo Vision in TP 5.5"]


def test_tpprobes_accepts_50(tmp_path):
    """Slug 50 reaches the 'no TP install' check, not the slug check (empty tree copy)."""
    (tmp_path / "scripts").mkdir()
    (tmp_path / "local" / "tp").mkdir(parents=True)
    copy = tmp_path / "scripts" / "tpprobes"
    copy.write_bytes(SCRIPT.read_bytes())
    copy.chmod(0o755)
    r = subprocess.run([str(copy), "50"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 2
    assert "unknown version slug" not in r.stderr
    assert "no TP install" in r.stderr


def test_tpprobes_50_skips():
    """5.0 has no objects and no Turbo Vision (measured: TPC 5.0 rejects PROBEOBJ's object
    type, Error 3, and PROBETV/PROBETVX's directives, Error 17). The other probes build."""
    r = _run("--skips", "50")
    assert r.returncode == 0, r.stderr
    assert r.stdout.splitlines() == ["SKIP 50 PROBEOBJ: no objects in TP 5.0",
                                     "SKIP 50 PROBETV: no Turbo Vision in TP 5.0",
                                     "SKIP 50 PROBETVX: no Turbo Vision in TP 5.0"]


@pytest.mark.parametrize("slug", ["60-1990", "60-1991", "70", "701"])
def test_tpprobes_no_skips_from_60(slug):
    r = _run("--skips", slug)
    assert r.returncode == 0, r.stderr
    assert r.stdout == ""


def test_tpprobes_skips_rejects_unknown_slug():
    r = _run("--skips", "59")
    assert r.returncode == 2
    assert "unknown version slug" in r.stderr


def test_probe_list_includes_probetvx():
    """PROBETVX is in tpprobes' probe list and in round1-build's list for every TV slug."""
    text = SCRIPT.read_text()
    assert "PROBETV PROBETVX PROBE7X)" in text
    assert (ROOT / "probes" / "PROBETVX.PAS").is_file()
    build = (ROOT / "scripts" / "round1-build").read_text()
    assert "PROBETV PROBETVX PROBE7X" in build
