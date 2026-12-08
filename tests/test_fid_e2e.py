"""End to end: build a fidb from PROBE.EXE, match the held-out HELD.EXE. Slow: `-m ghidra`.

The fixture result is a MEASUREMENT (reports/fixture-owlib.md); the bar is deliberately not
asserted here.
"""
import subprocess
from pathlib import Path

import pytest

from tpfidb.names import read_names
from tpfidb.validate import MIN_SIZE_BYTES, linear, read_matches, read_sizes, score

ROOT = Path(__file__).resolve().parent.parent
FIX = Path(__file__).parent / "fixtures" / "owlib"
LIBRARY = "OWFixture/1.0/default"
LIB_UNITS = {"lib_a", "lib_b"}

pytestmark = pytest.mark.ghidra


def _run(cmd, timeout=900):
    return subprocess.run([str(c) for c in cmd], capture_output=True, text=True, timeout=timeout)


@pytest.fixture(scope="module")
def pipeline(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("fide2e")
    probe_names, held_names = tmp / "probe.csv", tmp / "held.csv"
    for mapf, dest in (("PROBE.MAP", probe_names), ("HELD.MAP", held_names)):
        out = _run([ROOT / "scripts" / "owmap", FIX / mapf])
        assert out.returncode == 0, out.stderr
        dest.write_text(out.stdout)
    proj = tmp / "ghproj"
    proj.mkdir()
    r = _run([ROOT / "scripts" / "fidimport", "--project", f"{proj}/p", "--folder", LIBRARY,
              "--exe", FIX / "PROBE.EXE", "--names", probe_names, "--ledger", tmp / "led.csv"])
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    fidb = tmp / "probe.fidb"
    r = _run([ROOT / "scripts" / "fidbuild", "--project", f"{proj}/p", "--root", "/",
              "--out", fidb, "--units", ",".join(sorted(LIB_UNITS))])
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    matches, funcs = tmp / "matches.csv", tmp / "funcs.csv"
    m = _run([ROOT / "scripts" / "fidmatch", "--fidb", fidb, "--exe", FIX / "HELD.EXE",
              "--out", matches, "--functions", funcs])
    return {"tmp": tmp, "fidb": fidb, "match": m, "matches": matches, "funcs": funcs,
            "held": held_names, "truth_rows": read_names(held_names)}


def test_fidmatch_exits_clean_with_only_our_fidb(pipeline):
    m = pipeline["match"]
    assert m.returncode == 0, m.stdout[-3000:] + m.stderr[-3000:]
    active = [ln for ln in m.stderr.splitlines() if "FIDFILE ACTIVE" in ln]
    assert len(active) == 1 and str(pipeline["fidb"]) in active[0], m.stderr
    inactive = [ln for ln in m.stderr.splitlines() if "FIDFILE inactive" in ln]
    assert inactive, "bundled FidDbs should be listed as inactive"
    assert pipeline["matches"].read_text().splitlines()[0] == \
        "address,matched_name,libraries,candidates"


def test_held_out_scores_add_up(pipeline):
    assert pipeline["match"].returncode == 0
    rows = pipeline["truth_rows"]
    truth = [r for r in rows if r.unit in LIB_UNITS]
    own = [r for r in rows if r.unit not in LIB_UNITS]
    assert len(truth) == 8 and own, "HELD links 8 library functions plus its own code"
    sizes = read_sizes(pipeline["funcs"])
    matches = read_matches(pipeline["matches"])
    s = score(truth, matches, sizes, LIBRARY)

    big = [r for r in truth if sizes.get(linear(r.address), MIN_SIZE_BYTES) >= MIN_SIZE_BYTES]
    small = [r for r in truth if sizes.get(linear(r.address), MIN_SIZE_BYTES) < MIN_SIZE_BYTES]
    assert s.correct + s.wrong + s.missed == len(big)
    assert s.small_correct + s.small_wrong + s.small_missed == len(small)

    # the held-out program's own functions are negatives: never correct, any match counted
    applied = {linear(m.address): m for m in matches if m.matched_name}
    own_hits = [r for r in own if linear(r.address) in applied]
    assert s.false_positive + s.small_false_positive >= len(own_hits)
    own_names = {f"{r.unit}.{r.name}" for r in own}
    assert not any(applied[a].matched_name in own_names for a in applied)
    truth_addrs = {linear(r.address) for r in truth}
    assert all(linear(r.address) not in truth_addrs for r in own)


def test_fidmatch_refuses_missing_and_invalid_fidb(pipeline, tmp_path):
    base = [ROOT / "scripts" / "fidmatch", "--exe", FIX / "HELD.EXE", "--out", tmp_path / "m.csv"]
    r = _run(base + ["--fidb", tmp_path / "nope.fidb"], timeout=60)
    assert r.returncode == 2, r.stderr
    bad = tmp_path / "bad.fidb"
    bad.write_bytes(b"this is not a database")
    r = _run(base + ["--fidb", bad])
    assert r.returncode == 1, r.stdout[-2000:] + r.stderr[-2000:]
    assert "FAILED" in r.stderr and "log kept at" in r.stderr
    assert not (tmp_path / "m.csv").exists()
    assert not list(tmp_path.glob("m.csv.tmp.*"))


def test_fidmatch_refuses_existing_out(pipeline, tmp_path):
    """--out is never overwritten: exit 3 before Ghidra starts, file untouched."""
    out = tmp_path / "m.csv"
    out.write_text("keep")
    r = _run([ROOT / "scripts" / "fidmatch", "--fidb", pipeline["fidb"], "--exe", FIX / "HELD.EXE",
              "--out", out], timeout=60)
    assert r.returncode == 3, r.stderr
    assert "matching" not in r.stderr
    assert out.read_text() == "keep"


def test_fidvalidate_cli_reports(pipeline):
    assert pipeline["match"].returncode == 0
    r = _run([ROOT / "scripts" / "fidvalidate", "--truth", pipeline["held"],
              "--matches", pipeline["matches"], "--functions", pipeline["funcs"],
              "--library", LIBRARY, "--units", "lib_a,lib_b"], timeout=60)
    assert r.returncode in (0, 1), r.stderr
    assert "wrong_fraction:" in r.stdout and "recall:" in r.stdout
    r = _run([ROOT / "scripts" / "fidvalidate", "--truth", pipeline["held"],
              "--matches", pipeline["matches"], "--functions", pipeline["funcs"],
              "--library", LIBRARY], timeout=60)
    assert r.returncode == 2
