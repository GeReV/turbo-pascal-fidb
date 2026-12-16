import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from tpfidb.dosrun import DEFAULT_DOSBOX, run_dos
from tpfidb.tpcompile import (CompileError, check_fresh, check_map, compile_probe, error_lines,
                              uses_tpm_route)
from tpfidb.tpmap import made_by_tpmap, parse_tpmap

ROOT = Path(__file__).parent.parent
SCRIPT = ROOT / "scripts" / "tpcompile"
TP60 = ROOT / "local" / "tp" / "60-1990"

needs_tp = pytest.mark.skipif(
    not (Path(os.environ.get("TPFIDB_DOSBOX", DEFAULT_DOSBOX)).exists()
         and (TP60 / "TPC.EXE").exists()),
    reason="DOSBox-X or the TP 6.0 install absent",
)


# --- synthetic, always run ---------------------------------------------------------------

def test_check_fresh_accepts_new_files(tmp_path):
    # `start` is a marker file's mtime written before the output, as production does
    marker = tmp_path / "START.TXT"
    marker.write_text("m")
    start = marker.stat().st_mtime
    p = tmp_path / "X.MAP"
    p.write_text("x")
    check_fresh([p], start)


def test_check_fresh_same_clock_as_marker(tmp_path):
    # marker and output come from the same clock: an output written after the marker is never
    # older than it, however close the two writes are
    for i in range(200):
        marker = tmp_path / f"START{i}.TXT"
        marker.write_text("m")
        p = tmp_path / f"X{i}.MAP"
        p.write_text("x")
        check_fresh([p], marker.stat().st_mtime)


def test_check_fresh_rejects_stale_file(tmp_path):
    p = tmp_path / "X.MAP"
    p.write_text("x")
    old = time.time() - 3600
    os.utime(p, (old, old))
    with pytest.raises(CompileError, match="X.MAP"):
        check_fresh([p], time.time())


def test_check_fresh_rejects_missing_file(tmp_path):
    with pytest.raises(CompileError, match="X.EXE"):
        check_fresh([tmp_path / "X.EXE"], time.time())


def test_check_fresh_has_no_slack(tmp_path):
    # `start` is the mtime of a marker file written by DOS itself at the start of the batch,
    # so it is on the same (2-second, lagging) DOS clock as the outputs: no slack is needed,
    # and anything older than the marker is stale.
    p = tmp_path / "X.EXE"
    p.write_text("x")
    os.utime(p, (1_000_000.0, 1_000_000.0))
    check_fresh([p], 1_000_000.0)
    with pytest.raises(CompileError, match="stale"):
        check_fresh([p], 1_000_000.5)


def test_check_fresh_rejects_empty_file(tmp_path):
    p = tmp_path / "X.MAP"
    p.write_bytes(b"")
    with pytest.raises(CompileError, match="X.MAP is empty"):
        check_fresh([p], 0.0)


def test_error_lines_picks_tpc_error():
    log = ("Turbo Pascal  Version 6.0  (banner line)\r\n"
           "BAD.PAS(3): Error 3: Unknown identifier.\r\n  Foo := 1;\r\n  ^")
    assert error_lines(log) == ["BAD.PAS(3): Error 3: Unknown identifier."]


# --- needs DOSBox-X and the TP 6.0 install -----------------------------------------------

def _run(*args):
    return subprocess.run([str(SCRIPT), *map(str, args)], capture_output=True, text=True,
                          timeout=300)


@needs_tp
def test_tpcompile_reports_error(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "BADPROBE.PAS").write_text("program BadProbe;\r\nbegin\r\n  Foo := 1;\r\nend.\r\n")
    out = tmp_path / "out"
    out.mkdir()
    # A stale EXE/MAP from an earlier run must never be accepted as this run's output.
    (out / "BADPROBE.EXE").write_bytes(b"MZ stale")
    (out / "BADPROBE.MAP").write_text("stale map")
    r = _run("--tp", TP60, "--src", src / "BADPROBE.PAS", "--out", out)
    assert r.returncode == 1, r.stderr
    assert "Error 3: Unknown identifier" in r.stderr
    assert not (out / "BADPROBE.MAP").exists()
    assert not (out / "BADPROBE.EXE").exists()


@needs_tp
def test_tpcompile_builds_exe_and_map(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "GOODPROB.PAS").write_text("program GoodProb;\r\nbegin\r\n  WriteLn(1.5:4:1);\r\nend.\r\n")
    out = tmp_path / "out"
    r = _run("--tp", TP60, "--src", src / "GOODPROB.PAS", "--define", "N+", "--out", out)
    assert r.returncode == 0, r.stderr
    assert (out / "GOODPROB.EXE").read_bytes()[:2] == b"MZ"
    assert "Publics by Value" in (out / "GOODPROB.MAP").read_text("latin-1")
    # The exact DOS command line is recorded beside the outputs.
    assert (out / "TPC.CMD").read_text().strip() == "TPC /GD /Q /B /$N+ GOODPROB.PAS"
    assert "Version 6.0" in (out / "TPC.LOG").read_text("latin-1")


def test_tpcompile_usage_error_exits_2(tmp_path):
    r = _run("--src", tmp_path / "X.PAS")
    assert r.returncode == 2


# --- TP 4.0: the map comes from TPMAP (TPC 4.0 has no /GD) --------------------------------

TP40 = ROOT / "local" / "tp" / "40"

needs_tp40 = pytest.mark.skipif(
    not (Path(os.environ.get("TPFIDB_DOSBOX", DEFAULT_DOSBOX)).exists()
         and (TP40 / "TPC.EXE").exists() and (TP40 / "TPMAP.EXE").exists()),
    reason="DOSBox-X or the TP 4.0 install absent",
)

# A TPMAP-shaped segment table, synthetic (no Borland output as a fixture).
_SEG_TABLE = (" Start  Stop   Length Name               Class\r\n\r\n"
              " 00000H 0001FH 00020H X                  CODE\r\n"
              " 00020H 0003FH 00020H DATA               DATA\r\n\r\n"
              "  Address         Publics by Value\r\n\r\n 0000:0000       @\r\n")


def _install(tmp_path, signature, tpmap=True):
    tp = tmp_path / "tp"
    tp.mkdir()
    (tp / "TPC.EXE").write_bytes(b"MZ")
    (tp / "TURBO.TPL").write_bytes(signature + b"\0" * 60)
    if tpmap:
        (tp / "TPMAP.EXE").write_bytes(b"MZ")
    return tp


def test_tpm_route_is_chosen_by_the_tpl_signature(tmp_path):
    for sig, want in ((b"TPU0", True), (b"TPU5", False), (b"TPU6", False), (b"TPU9", False),
                      (b"TPUQ", False)):
        d = tmp_path / sig.decode()
        d.mkdir()
        assert uses_tpm_route(_install(d, sig)) is want


def test_tpm_route_needs_tpmap(tmp_path):
    src = tmp_path / "X.PAS"
    src.write_text("program X;\r\nbegin\r\nend.\r\n")
    tp = _install(tmp_path, b"TPU0", tpmap=False)
    with pytest.raises(ValueError, match="TPMAP.EXE"):
        compile_probe(tp, src, tmp_path / "out")


def test_check_map_accepts_a_segment_table(tmp_path):
    p = tmp_path / "X.MAP"
    p.write_text(_SEG_TABLE)
    check_map(p)


def test_check_map_rejects_missing_map(tmp_path):
    with pytest.raises(CompileError, match="X.MAP was not written"):
        check_map(tmp_path / "X.MAP")


def test_check_map_rejects_empty_map(tmp_path):
    p = tmp_path / "X.MAP"
    p.write_bytes(b"")
    with pytest.raises(CompileError, match="X.MAP is empty"):
        check_map(p)


def test_check_map_rejects_map_without_segment_table(tmp_path):
    p = tmp_path / "X.MAP"
    p.write_text("\r\n  Address         Publics by Value\r\n\r\n 0000:0000       @\r\n")
    with pytest.raises(CompileError, match="no segment table"):
        check_map(p)


@needs_tp40
def test_tpc40_tpm_route(tmp_path):
    """4.0: TPC /$T+ writes the TPM, TPMAP makes the map; the /$T+ EXE equals a plain build."""
    out = tmp_path / "out"
    r = _run("--tp", TP40, "--src", ROOT / "probes" / "PROBETXT.PAS", "--out", out)
    assert r.returncode == 0, r.stderr
    assert (out / "TPC.CMD").read_text().splitlines() == ["TPC /Q /B /$T+ PROBETXT.PAS",
                                                          "TPMAP PROBETXT"]
    assert "Version 4.0" in (out / "TPC.LOG").read_text("latin-1")
    assert "TPMAP  Version 4.0" in (out / "TPMAP.LOG").read_text("latin-1")
    assert made_by_tpmap(out / "PROBETXT.MAP")
    m = parse_tpmap((out / "PROBETXT.MAP").read_text("latin-1"), tpmap_made=True)
    assert [s.name for s in m.segments if s.cls == "CODE"] == ["PROBETXT", "SYSTEM"]
    assert m.rows == []  # System only: its TPMAP `@` gives no row (tpmap)

    # the same source, plain TPC (no /$T+), in its own work dir
    plain = tmp_path / "plain"
    plain.mkdir()
    for f in ("TPC.EXE", "TURBO.TPL"):
        shutil.copy2(TP40 / f, plain / f)
    shutil.copyfile(ROOT / "probes" / "PROBETXT.PAS", plain / "PROBETXT.PAS")
    d = run_dos(plain, ["TPC /Q /B PROBETXT.PAS > TPC.LOG"], timeout_s=300)
    assert d.returncode == 0, d.log[-500:]
    assert (plain / "PROBETXT.EXE").read_bytes() == (out / "PROBETXT.EXE").read_bytes()
