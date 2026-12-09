"""scripts/tpprobes: slug validation (no DOSBox, no Borland files needed)."""
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "tpprobes"


def _run(*args):
    return subprocess.run([str(SCRIPT), *map(str, args)], capture_output=True, text=True,
                          timeout=60)


def test_tpprobes_accepts_60_1991():
    """A known slug with no install reaches the 'no TP install' check, not the slug check."""
    if (ROOT / "local" / "tp" / "60-1991" / "TPC.EXE").exists():
        return  # installed: this refusal path cannot be reached
    r = _run("60-1991")
    assert r.returncode == 2
    assert "unknown version slug" not in r.stderr
    assert "no TP install" in r.stderr


def test_tpprobes_rejects_unknown_slug():
    r = _run("59")
    assert r.returncode == 2
    assert "unknown version slug" in r.stderr
