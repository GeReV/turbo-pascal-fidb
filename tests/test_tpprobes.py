"""scripts/tpprobes: slug validation (no DOSBox, no Borland files needed)."""
import subprocess
from pathlib import Path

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
    """5.5 has no Turbo Vision: the script names PROBETV and PROBETVX as 55's two skips."""
    text = SCRIPT.read_text()
    assert "SKIP 55 PROBETV: no Turbo Vision in TP 5.5" in text
    skip_lines = [ln for ln in text.splitlines() if "SKIP " in ln and "echo" in ln]
    assert len(skip_lines) == 2


def test_probe_list_includes_probetvx():
    """PROBETVX is in tpprobes' probe list and in round1-build's list for every TV slug."""
    text = SCRIPT.read_text()
    assert "PROBETV PROBETVX PROBE7X; do" in text
    assert (ROOT / "probes" / "PROBETVX.PAS").is_file()
    build = (ROOT / "scripts" / "round1-build").read_text()
    assert "PROBETV PROBETVX PROBE7X" in build


def test_55_skips_probetvx():
    """5.5 has no Turbo Vision: PROBETVX is skipped for 55 with its own SKIP line."""
    assert "SKIP 55 PROBETVX: no Turbo Vision in TP 5.5" in SCRIPT.read_text()
