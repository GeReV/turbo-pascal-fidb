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


def test_timeout_kills(tmp_path):
    (tmp_path / "HANG.COM").write_bytes(HANG.read_bytes())
    t0 = time.monotonic()
    r = run_dos(tmp_path, ["HANG.COM"], timeout_s=10)
    assert r.returncode == 124
    assert time.monotonic() - t0 < 30
    assert r.pids
    for pid in r.pids:
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)
