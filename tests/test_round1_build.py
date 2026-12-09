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
    assert "naming inputs" in r.stderr
    assert not (tmp_path / "gh").exists() and not (tmp_path / "x.fidb").exists()


def test_rescore_refuses_matches_of_another_database(tmp_path):
    db = tmp_path / "x.fidb"
    db.write_bytes(b"new database")
    d = tmp_path / "work" / "score" / "70" / "ARTY"
    d.mkdir(parents=True)
    (d / "matches.csv").write_text("m\n")
    (d / "functions.csv").write_text("f\n")
    (d / "DB.sha256").write_text("0" * 64 + "\n")
    r = _run("--rescore", "--db", db, "--work", tmp_path / "work", "--project", tmp_path / "gh" / "tpfid")
    assert r.returncode == 3, r.stdout + r.stderr
    assert "was not made with" in r.stderr
    (d / "DB.sha256").unlink()  # a match without a recorded database is refused too
    r = _run("--rescore", "--db", db, "--work", tmp_path / "work", "--project", tmp_path / "gh" / "tpfid")
    assert r.returncode == 3, r.stdout + r.stderr
    assert not (tmp_path / "gh").exists()


SLUGS = ("60-1990", "60-1991", "70", "701")
PROBES = ("OVERLAP", "PROBE87", "PROBE87-87", "PROBEOVR", "PROBEOBJ", "PROBETXT", "PROBEUNI",
          "PROBETV", "PROBE7X")
# the non-probe naming inputs, in the driver's order
FP_FILES = ["reports/names-60-1990.csv", "reports/names-60-1991.csv",
            "inputs/hand-names-60-1991.csv", "local/round1/rtl00/SYSTEM.PAS"]


def _fp_lines(zeroed):
    """The driver's names.fp as it would be now, with the hash of the repo-relative file
    `zeroed` replaced by zeros (as if that input had changed since WORK/lib was made)."""
    import hashlib

    from tpfidb import rtlnames
    rows = rtlnames.read_rows(ROOT / "inputs" / "hand-names-7x.csv")
    lines = [f"{v},{k},{n}" for v in rtlnames.VERSIONS
             for k, n in sorted(rtlnames.reviewed(rows, v).items())]
    files = list(FP_FILES)
    for s in SLUGS:
        for p in PROBES:
            b = ROOT / "local" / "build" / s / p
            files += [str(x.relative_to(ROOT)) for x in sorted(b.glob("*.EXE"))]
            files += [f"local/build/{s}/{p}/NAMES.csv", f"local/build/{s}/{p}/SEEDS.csv"]
    assert zeroed in files
    for f in files:
        h = hashlib.sha256((ROOT / f).read_bytes()).hexdigest()
        if f == zeroed:
            h = "0" * 64
        lines.append(f"{h}  {f}")
    return "\n".join(lines)


def _inputs_present():
    return all((ROOT / "local" / "build" / s / "OVERLAP" / "SEEDS.csv").exists() for s in SLUGS) \
        and (ROOT / "local" / "round1" / "rtl00" / "SYSTEM.PAS").exists()


def _refuses_only(tmp_path, zeroed):
    work = tmp_path / "work"
    (work / "lib").mkdir(parents=True)
    (work / "names.fp").write_text(_fp_lines(zeroed))
    r = _run("--db", tmp_path / "x.fidb", "--work", work, "--project", tmp_path / "gh" / "tpfid")
    assert r.returncode == 3, r.stdout + r.stderr
    assert "naming inputs" in r.stderr
    diff = [x for x in r.stderr.splitlines() if x[:1] in "<>"]
    assert len(diff) == 2 and all(zeroed in x for x in diff), r.stderr
    assert not (tmp_path / "gh").exists() and not (tmp_path / "x.fidb").exists()


def test_round1_build_refuses_changed_probe_input(tmp_path):
    """names.fp also covers the tier names, SYSTEM.PAS and each probe build's EXE, NAMES.csv
    and SEEDS.csv: one changed probe SEEDS.csv -> exit 3, and the refusal names just it."""
    import pytest
    if not _inputs_present():
        pytest.skip("Borland input absent")
    _refuses_only(tmp_path, "local/build/70/OVERLAP/SEEDS.csv")


def test_fingerprint_covers_both_6_0_tier_files(tmp_path):
    """Both 6.0 tier CSVs and the 1991 hand rows are naming inputs: a change to any of them
    after the lib step -> exit 3 naming just that file."""
    import pytest
    if not _inputs_present():
        pytest.skip("Borland input absent")
    for f in ("reports/names-60-1991.csv", "reports/names-60-1990.csv",
              "inputs/hand-names-60-1991.csv"):
        sub = tmp_path / f.replace("/", "_")
        sub.mkdir()
        _refuses_only(sub, f)


def test_driver_knows_four_versions():
    """Synthetic (no Borland input): the driver's slugs, the 1991 library name, and its tiers."""
    text = SCRIPT.read_text()
    assert "SLUGS=(60-1990 60-1991 70 701)" in text
    assert '[60-1991]="6.0 (6-11-1991)"' in text
    assert "reports/names-60-1991.csv" in text and "inputs/hand-names-60-1991.csv" in text


def test_library_gate_expects_four():
    """The combined database must hold one library per version: the gate reads 4."""
    import re
    text = SCRIPT.read_text()
    gates = re.findall(r'\^FIDB \.\*: (\d+) libraries', text)
    assert gates == ["4"], gates
