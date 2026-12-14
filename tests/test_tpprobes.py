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
    """PROBETVX is in tpprobes' probe list for every TV slug."""
    text = SCRIPT.read_text()
    assert "PROBETV PROBETVX PROBE7X)" in text
    assert (ROOT / "probes" / "PROBETVX.PAS").is_file()


def _guard_tree(tmp_path):
    """A copy of tpprobes in a tree that mirrors the repository's protected paths, each holding
    a SENTINEL, with a stand-in TP install: only the --out guard stands between a protected
    --out and its `rm -rf`."""
    (tmp_path / "scripts").mkdir()
    copy = tmp_path / "scripts" / "tpprobes"
    copy.write_bytes(SCRIPT.read_bytes())
    copy.chmod(0o755)
    tp = tmp_path / "local" / "tp" / "70"
    tp.mkdir(parents=True)
    (tp / "TPC.EXE").write_text("stand-in")
    for d in ("dist/r10", "dist/r5", "local/round1"):
        (tmp_path / d).mkdir(parents=True)
    sentinels = [tmp_path / d / "SENTINEL" for d in ("dist/r10", "dist/r5", "local/tp/70",
                                                    "local/round1", ".")]
    for s in sentinels:
        s.write_text("keep")
    return copy, sentinels


@pytest.mark.parametrize("out", ["dist/r10", ".", "dist", "local/tp/70", "local", "dist/r5/x",
                                 "local/round1", "ABS:dist/r10", "ABS:local/tp", "LINK:70"])
def test_tpprobes_refuses_a_protected_out(tmp_path, out):
    copy, sentinels = _guard_tree(tmp_path)
    if out.startswith("ABS:"):
        out = str(tmp_path / out[4:])
    elif out.startswith("LINK:"):
        # a symlink elsewhere that resolves into local/tp: judged on the realpath
        (tmp_path / "link").symlink_to(tmp_path / "local" / "tp")
        out = str(tmp_path / "link" / out[5:])
    r = subprocess.run([str(copy), "70", "--tp", str(tmp_path / "local" / "tp" / "70"),
                        "--out", out], capture_output=True, text=True, timeout=60, cwd=tmp_path)
    assert r.returncode == 2, (out, r.stdout, r.stderr)
    assert "refusing" in r.stderr
    for s in sentinels:
        assert s.read_text() == "keep", f"{s} was removed for --out {out}"


def test_tpprobes_accepts_40(tmp_path):
    """Slug 40 reaches the 'no TP install' check, not the slug check (empty tree copy)."""
    (tmp_path / "scripts").mkdir()
    (tmp_path / "local" / "tp").mkdir(parents=True)
    copy = tmp_path / "scripts" / "tpprobes"
    copy.write_bytes(SCRIPT.read_bytes())
    copy.chmod(0o755)
    r = subprocess.run([str(copy), "40"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 2
    assert "unknown version slug" not in r.stderr
    assert "no TP install" in r.stderr


def test_tpprobes_40_skips():
    """4.0 has no $E switch, no overlays, no objects and no Turbo Vision (measured: TPC 4.0
    rejects `/$E-` as an invalid option; with their 4.0-invalid directives trimmed, PROBEOVR
    stops at `uses Overlay` (Error 15, OVERLAY.TPU), PROBEOBJ at its object type (Error 3),
    PROBETV/PROBETVX at their Turbo Vision units (Error 15)). The other probes build."""
    r = _run("--skips", "40")
    assert r.returncode == 0, r.stderr
    assert r.stdout.splitlines() == ["SKIP 40 PROBE87-87: no $E switch in TP 4.0",
                                     "SKIP 40 PROBEOVR: no overlays in TP 4.0",
                                     "SKIP 40 PROBEOBJ: no objects in TP 4.0",
                                     "SKIP 40 PROBETV: no Turbo Vision in TP 4.0",
                                     "SKIP 40 PROBETVX: no Turbo Vision in TP 4.0"]


BUILD40 = ROOT / "local" / "build" / "40"
TPL40 = ROOT / "local" / "tp" / "40" / "TURBO.TPL"


def test_tp40_probes_place_every_system_entry():
    """The 4.0 probes (scripts/tpprobes 40, maps from TPMAP) against the TPU0 System unit.

    Per probe: the TPMAP map's System segment length equals the summed sizes of the blocks
    placed in it, and every placed block's TPU bytes equal the EXE's except at fixup bytes.
    Across the probes the placed entries and blocks are exactly the TPU's 152 and 34."""
    import csv
    import re
    import struct

    from tpfidb.tpu import read_system_unit

    probes = sorted(p for p in BUILD40.glob("*") if (p / "ENTRIES.csv").exists())
    if not TPL40.exists() or not probes:
        pytest.skip("4.0 install or probes absent (scripts/tpprobes 40)")
    unit = read_system_unit(TPL40.read_bytes())
    all_entries, all_blocks = set(), set()
    for d in probes:
        exe_path = next(d.glob("*.EXE"))
        system_seg = re.compile(r"^\s*([0-9A-F]{5})H [0-9A-F]{5}H ([0-9A-F]{5})H SYSTEM\s+CODE")
        map_lines = exe_path.with_suffix(".MAP").read_text("ascii").splitlines()
        seg = [m for m in map(system_seg.match, map_lines) if m]
        assert len(seg) == 1, d.name
        start, length = int(seg[0][1], 16), int(seg[0][2], 16)
        exe = exe_path.read_bytes()
        image = exe[struct.unpack_from("<H", exe, 8)[0] * 16:]
        placed = {}
        for r in csv.DictReader((d / "ENTRIES.csv").open()):
            e = unit.entries[int(r["index"]) - 1]
            assert e.block == int(r["block"]), (d.name, r)
            at = int(r["address"].split(":")[1], 16) - e.offset
            assert placed.setdefault(e.block, at) == at, (d.name, r)
            all_entries.add(e.index)
        assert sum(unit.blocks[b].size for b in placed) == length, d.name
        for bi, at in placed.items():
            blk = unit.blocks[bi]
            linked = image[start + at:start + at + blk.size]
            diffs = {i for i in range(blk.size) if blk.code[i] != linked[i]}
            assert diffs <= set(blk.fixups), (d.name, bi, sorted(diffs - set(blk.fixups)))
        all_blocks |= placed.keys()
    assert all_entries == set(range(1, 153))
    assert all_blocks == set(range(34))
