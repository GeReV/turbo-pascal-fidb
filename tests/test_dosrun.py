import os
import time
from pathlib import Path

import pytest

from tpfidb.dosrun import DEFAULT_DOSBOX, run_dos

HANG = Path(__file__).parent / "fixtures" / "dos" / "HANG.COM"

pytestmark = pytest.mark.skipif(
    not Path(os.environ.get("TPFIDB_DOSBOX", DEFAULT_DOSBOX)).exists(),
    reason="DOSBox-X not installed",
)


def _find(d: Path, name: str):
    return next((p for p in d.iterdir() if p.name.upper() == name), None)


def test_echo_writes_file(tmp_path):
    r = run_dos(tmp_path, ["ECHO hi> OUT.TXT"])
    assert r.returncode == 0
    out = _find(tmp_path, "OUT.TXT")
    assert out is not None
    assert b"hi" in out.read_bytes()
    # runner leaves nothing else behind
    assert [p.name.upper() for p in tmp_path.iterdir()] == ["OUT.TXT"]


def test_many_commands_not_dropped(tmp_path):
    cmds = [f"ECHO {i}> F{i}.TXT" for i in range(30)]
    r = run_dos(tmp_path, cmds)
    assert r.returncode == 0
    assert {p.name.upper() for p in tmp_path.iterdir()} == {f"F{i}.TXT" for i in range(30)}


def _dead(pid: int, wait_s: float = 5.0) -> bool:
    """True when the pid is gone or a zombie (a zombie is dead, just unreaped)."""
    end = time.monotonic() + wait_s
    while time.monotonic() < end:
        try:
            state = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
        except OSError:
            return True
        if state in ("Z", "X"):
            return True
        time.sleep(0.1)
    return False


def _stub(tmp_path: Path) -> tuple[Path, Path]:
    """A fake `dosbox`: spawns a background child holding stdout, records its pid, then hangs."""
    pidfile = tmp_path / "child.pid"
    stub = tmp_path / "stubdosbox"
    stub.write_text(f"#!/usr/bin/env bash\nsleep 300 &\necho $! > {pidfile}\nsleep 300\n")
    stub.chmod(0o755)
    return stub, pidfile


def test_timeout_kills(tmp_path):
    (tmp_path / "HANG.COM").write_bytes(HANG.read_bytes())
    t0 = time.monotonic()
    r = run_dos(tmp_path, ["ECHO started> STARTED.TXT", "HANG.COM"], timeout_s=10)
    assert r.returncode == 124
    assert time.monotonic() - t0 < 30
    assert _find(tmp_path, "STARTED.TXT") is not None  # the batch really got as far as HANG.COM
    assert r.pids
    for pid in r.pids:
        assert _dead(pid)


def test_timeout_kills_descendants(tmp_path):
    stub, pidfile = _stub(tmp_path)
    r = run_dos(tmp_path, ["X"], timeout_s=2, dosbox=stub)
    assert r.returncode == 124
    assert _dead(int(pidfile.read_text()))


def test_exception_kills_group(tmp_path, monkeypatch):
    import subprocess

    from tpfidb import dosrun

    stub, pidfile = _stub(tmp_path)

    class Boom(subprocess.Popen):
        def communicate(self, *a, **k):
            for _ in range(50):  # let the stub record its child's pid first
                if pidfile.exists() and pidfile.read_text().strip():
                    break
                time.sleep(0.1)
            raise KeyboardInterrupt

    monkeypatch.setattr(dosrun.subprocess, "Popen", Boom)
    with pytest.raises(KeyboardInterrupt):
        run_dos(tmp_path, ["X"], timeout_s=60, dosbox=stub)
    assert _dead(int(pidfile.read_text()))


def test_batch_aborted_before_marker_is_rc1(tmp_path):
    r = run_dos(tmp_path, ["EXIT"])
    assert r.returncode == 1


def test_cli_rejects_newline_in_command(tmp_path):
    import subprocess
    r = subprocess.run(
        [str(Path(__file__).resolve().parent.parent / "scripts" / "dosrun"), "--dir", str(tmp_path),
         "--", "ECHO a\nECHO b"],
        capture_output=True, text=True,
    )
    assert r.returncode == 2 and "newline" in r.stderr
    assert list(tmp_path.iterdir()) == []
