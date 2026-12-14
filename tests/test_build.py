"""scripts/build: argument refusals and the build's constants (no Ghidra, DOSBox or Borland
files needed). The full run is checked by comparing its output with the release."""
import hashlib
import json
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "build"

SLUGS = ["40", "50", "55", "60-1990", "60-1991", "70", "701"]
# The seven libraries of the released combined FidDb, as ListFidDb lists them (its FIDLIB
# rows; a local listing of the release, if present, is checked below).
LIBRARIES = {"40": "Turbo Pascal/4.0/real-mode",
             "50": "Turbo Pascal/5.0/real-mode",
             "55": "Turbo Pascal/5.5/real-mode",
             "60-1990": "Turbo Pascal/6.0 (10-23-1990)/real-mode",
             "60-1991": "Turbo Pascal/6.0 (6-11-1991)/real-mode",
             "70": "Turbo Pascal/7.0 (1992)/real-mode",
             "701": "Turbo Pascal/7.01/real-mode"}
# family -> its versions (4: 4.0; 5: 5.0 and 5.5; 6.0: both 6.0 releases; 7: 7.0 and 7.01)
FAMILIES = {"4": ["40"], "5": ["50", "55"], "6.0": ["60-1990", "60-1991"], "7": ["70", "701"]}
OUTPUTS = sorted([
    "turbo-pascal-real-mode.fidb", "turbo-pascal-4-real-mode.fidb", "turbo-pascal-5-real-mode.fidb",
    "turbo-pascal-6.0-real-mode.fidb", "turbo-pascal-7-real-mode.fidb",
    *(f"turbo-pascal-{v}-real-mode.{ext}"
      for v in ("4.0", "5.0", "5.5", "6.0-1990", "6.0-1991", "7.0", "7.01")
      for ext in ("gdt", "prototypes.json"))])


def _run(*args, cwd=ROOT):
    return subprocess.run([str(SCRIPT), *map(str, args)], capture_output=True, text=True,
                          timeout=60, cwd=cwd)


def _plan() -> list[list[str]]:
    r = _run("--plan")
    assert r.returncode == 0, r.stderr
    return [line.split("\t") for line in r.stdout.splitlines()]


def test_usage_exit_2():
    r = _run("--no-such-flag")
    assert r.returncode == 2 and "unknown argument" in r.stderr
    assert _run("--out").returncode == 2                       # missing value
    assert _run("--steps", "probes,nope").returncode == 2      # unknown step
    assert _run("--tp", "99=/x").returncode == 2               # unknown slug
    assert _run("--help").returncode == 0


@pytest.mark.parametrize("out", ["dist/r10", "dist/r10/", "./dist/r10", "dist/r5", "dist/r9", "dist/r11",
                                 ".", "./", str(ROOT), "dist/../dist/r7"])
def test_refuses_protected_out(out):
    r = _run("--out", out, "--plan")
    assert r.returncode == 2, (out, r.stdout, r.stderr)
    assert "refusing" in r.stderr


def test_refusal_comes_before_any_input_check(tmp_path):
    # from another directory, with every input missing: still the --out refusal (exit 2)
    r = _run("--out", ROOT / "dist" / "r10", "--tp", f"70={tmp_path}/none", cwd=tmp_path)
    assert r.returncode == 2 and "refusing" in r.stderr


def test_slugs_and_families():
    plan = _plan()
    assert [row[1:] for row in plan if row[0] == "SLUG"] == [[s, LIBRARIES[s]] for s in SLUGS]
    fam = {row[1]: (row[2], row[3].split(",")) for row in plan if row[0] == "FAMILY"}
    assert {k: v[1] for k, v in fam.items()} == FAMILIES
    assert {k: v[0] for k, v in fam.items()} == {
        "4": "turbo-pascal-4-real-mode.fidb", "5": "turbo-pascal-5-real-mode.fidb", "6.0": "turbo-pascal-6.0-real-mode.fidb",
        "7": "turbo-pascal-7-real-mode.fidb"}


def test_libraries_match_the_release_listing():
    listing = ROOT / "local" / "r11" / "listfid.tsv"
    if not listing.exists():
        pytest.skip("no r11 ListFidDb output")
    libs = ["/".join(line.split("\t")[1:4]) for line in listing.read_text().splitlines()
            if line.startswith("FIDLIB\t")]
    assert libs == [LIBRARIES[s] for s in SLUGS]


def test_output_names():
    assert sorted(row[1] for row in _plan() if row[0] == "OUTPUT") == OUTPUTS
    r11 = ROOT / "dist" / "r11"
    if r11.is_dir():
        assert sorted(p.name for p in r11.iterdir()) == OUTPUTS


def test_refuses_an_out_holding_a_release_file(tmp_path):
    (tmp_path / "turbo-pascal-7.0-real-mode.gdt").write_text("x")
    r = _run("--out", tmp_path, "--work", tmp_path / "w", "--steps", "protos")
    assert r.returncode == 1 and "already holds" in r.stderr, r.stderr


@pytest.mark.parametrize("out", ["dist", "local", "/", "local/tp/70", "local/round1/x"])
def test_refuses_an_out_in_or_above_a_protected_tree(out):
    r = _run("--out", out, "--plan")
    assert r.returncode == 2 and "refusing" in r.stderr, (out, r.stderr)


@pytest.mark.parametrize("work", ["dist/r10", "dist/r5/w", ".", str(ROOT), "dist", "local",
                                  "local/tp/70", "local/round1", str(ROOT / "local" / "tp"),
                                  "local/../dist/r8", "/"])
def test_refuses_a_protected_work(work):
    r = _run("--work", work, "--plan")
    assert r.returncode == 2, (work, r.stdout, r.stderr)
    assert "--work" in r.stderr and "refusing" in r.stderr


def test_protected_path_is_the_same_in_build_and_tpprobes():
    def block(path):
        text = path.read_text()
        return text[text.index("# --- protected_path"):text.index("# --- end protected_path")]
    assert block(SCRIPT) == block(ROOT / "scripts" / "tpprobes")


FIDBS = ["turbo-pascal-real-mode.fidb", "turbo-pascal-4-real-mode.fidb",
         "turbo-pascal-5-real-mode.fidb", "turbo-pascal-6.0-real-mode.fidb",
         "turbo-pascal-7-real-mode.fidb"]
FAMILY_OF = {"4.0": 1, "5.0": 2, "5.5": 2, "6.0-1990": 3, "6.0-1991": 3, "7.0": 4, "7.01": 4}


def _complete(out: Path, work: Path, name: str, *paired: str) -> None:
    """Write NAME into --out and record it as a step does (WORK/done/NAME.sha256)."""
    if not (out / name).exists():
        (out / name).write_text(name)
    lines = [f"{hashlib.sha256((out / n).read_bytes()).hexdigest()}  {n}\n"
             for n in (name, *paired)]
    (work / "done").mkdir(parents=True, exist_ok=True)
    (work / "done" / f"{name}.sha256").write_text("".join(lines))


def test_rerun_skips_completed_fidbs(tmp_path):
    out, work = tmp_path / "out", tmp_path / "work"
    out.mkdir()
    for f in FIDBS:
        _complete(out, work, f)
    r = _run("--out", out, "--work", work, "--steps", "fidb")
    assert r.returncode == 0, r.stderr
    assert "already complete" in r.stderr and "skipped" in r.stderr


def test_rerun_skips_completed_protos(tmp_path):
    out, work = tmp_path / "out", tmp_path / "work"
    out.mkdir()
    for f in FIDBS:
        _complete(out, work, f)
    for v, fam in FAMILY_OF.items():
        for ext in ("gdt", "prototypes.json"):
            _complete(out, work, f"turbo-pascal-{v}-real-mode.{ext}", FIDBS[0], FIDBS[fam])
    r = _run("--out", out, "--work", work, "--steps", "protos")
    assert r.returncode == 0, r.stderr
    assert r.stderr.count("is already complete; skipped") == 14, r.stderr


def test_rerun_refuses_an_output_changed_since_it_was_completed(tmp_path):
    out, work = tmp_path / "out", tmp_path / "work"
    out.mkdir()
    for f in FIDBS:
        _complete(out, work, f)
    (out / FIDBS[2]).write_text("partial")
    r = _run("--out", out, "--work", work, "--steps", "fidb")
    assert r.returncode == 1 and "already holds" in r.stderr and FIDBS[2] in r.stderr, r.stderr


def _all_complete(out: Path, work: Path) -> None:
    out.mkdir()
    for f in FIDBS:
        _complete(out, work, f)
    for v, fam in FAMILY_OF.items():
        for ext in ("gdt", "prototypes.json"):
            _complete(out, work, f"turbo-pascal-{v}-real-mode.{ext}", FIDBS[0], FIDBS[fam])


SIDECAR_70 = "turbo-pascal-7.0-real-mode.prototypes.json"


def _sidecar_rebuilt(r, out: Path) -> None:
    """The 7.0 sidecar was rebuilt (by tpprotos; no Ghidra) and nothing else was touched."""
    assert r.returncode == 0, r.stderr
    assert f"{SIDECAR_70}: an input or a paired FidDb changed" in r.stderr, r.stderr
    assert r.stderr.count("is already complete; skipped") == 13, r.stderr
    assert json.loads((out / SIDECAR_70).read_text())["slug"] == "70"


def test_a_changed_protos_csv_invalidates_the_protos_record(tmp_path):
    """A record whose checksum for data/reports/prototypes-70.csv is no longer the file's (the
    CSV changed after the sidecar was built): the sidecar is rebuilt, not skipped."""
    out, work = tmp_path / "out", tmp_path / "work"
    _all_complete(out, work)
    csv = ROOT / "data" / "reports" / "prototypes-70.csv"
    rec = work / "done" / f"{SIDECAR_70}.sha256"
    rec.write_text(rec.read_text() + f"{'0' * 64}  {csv}\n")
    r = _run("--out", out, "--work", work, "--steps", "protos")
    _sidecar_rebuilt(r, out)
    # its new record covers the protos CSVs and the tool code
    text = rec.read_text()
    for k in ("prototypes", "structs", "validation", "relations"):
        assert f"data/reports/{k}-70.csv" in text
    assert "scripts/tpprotos" in text and "src/tpfidb/protos.py" in text
    r = _run("--out", out, "--work", work, "--steps", "protos")
    assert r.returncode == 0 and r.stderr.count("is already complete; skipped") == 14, r.stderr


def test_a_rebuilt_fidb_invalidates_the_protos_paired_with_it(tmp_path):
    out, work = tmp_path / "out", tmp_path / "work"
    _all_complete(out, work)
    # the 7 family file rebuilt since: only the 7.x files are out of date; keep 7.0's .gdt
    # and 7.01's files current so that the run needs no Ghidra
    (out / FIDBS[4]).write_text("rebuilt")
    _complete(out, work, FIDBS[4])
    for name in ("turbo-pascal-7.0-real-mode.gdt", "turbo-pascal-7.01-real-mode.gdt",
                 "turbo-pascal-7.01-real-mode.prototypes.json"):
        _complete(out, work, name, FIDBS[0], FIDBS[4])
    r = _run("--out", out, "--work", work, "--steps", "protos")
    _sidecar_rebuilt(r, out)
