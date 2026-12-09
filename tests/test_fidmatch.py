"""fidmatch imports a target like a real one: MzLastPage (a loader correction), no seeds, no
names. Slow: run with `uv run pytest -m ghidra`."""
import csv
import subprocess
from pathlib import Path

import pytest

from test_fidimport import _mz

ROOT = Path(__file__).resolve().parent.parent
FIX = Path(__file__).parent / "fixtures" / "owlib"

pytestmark = pytest.mark.ghidra


def _run(cmd, timeout=900):
    return subprocess.run([str(c) for c in cmd], capture_output=True, text=True, timeout=timeout)


@pytest.fixture(scope="module")
def fidb(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("fidmatch")
    names = tmp / "probe.csv"
    out = _run([ROOT / "scripts" / "owmap", FIX / "PROBE.MAP"])
    assert out.returncode == 0, out.stderr
    names.write_text(out.stdout)
    proj = tmp / "ghproj"
    proj.mkdir()
    r = _run([ROOT / "scripts" / "fidimport", "--project", f"{proj}/p", "--folder",
              "OWFixture/1.0/default", "--exe", FIX / "PROBE.EXE", "--names", names,
              "--ledger", tmp / "led.csv"])
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    db = tmp / "probe.fidb"
    r = _run([ROOT / "scripts" / "fidbuild", "--project", f"{proj}/p", "--root", "/",
              "--out", db, "--units", "lib_a,lib_b"])
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    return db


def test_fidmatch_loads_the_mz_last_page(fidb, tmp_path):
    """e_cblp == 0: Ghidra's MzLoader drops the full last page. A held-out program must be
    imported as fidimport imports a library program (with MzLastPage), or a library routine
    in its last page is never a function and can never be matched."""
    image = bytearray(1024 - 32)
    image[0:8] = bytes([0xE8, 0xBD, 0x03, 0xB8, 0x00, 0x4C, 0xCD, 0x21])  # CALL 03C0; exit
    image[0x3C0:0x3C4] = bytes([0xB8, 0x01, 0x00, 0xC3])                 # MOV AX,1; RET
    exe = _mz(tmp_path / "LASTPAGE.EXE", bytes(image), 1024)
    out, funcs = tmp_path / "m.csv", tmp_path / "f.csv"
    r = _run([ROOT / "scripts" / "fidmatch", "--fidb", fidb, "--exe", exe, "--out", out,
              "--functions", funcs])
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    assert "MZLASTPAGE OK initialized=512 relocated=0" in r.stderr
    rows = {f["address"]: f for f in csv.DictReader(funcs.open())}
    assert int(rows["1000:03c0"]["body_size"]) == 4
