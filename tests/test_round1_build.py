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
ALL_SLUGS = ("50", "55") + SLUGS
PROBES = ("OVERLAP", "PROBE87", "PROBE87-87", "PROBEOVR", "PROBEOBJ", "PROBETXT", "PROBEUNI",
          "PROBETV", "PROBETVX", "PROBE7X")
# the probes a version does not have (scripts/tpprobes --skips)
NOT_BUILT = {"50": ("PROBEOBJ", "PROBETV", "PROBETVX"), "55": ("PROBETV", "PROBETVX")}
# the non-probe naming inputs, in the driver's order
FP_FILES = ["reports/names-50.csv", "inputs/hand-names-50.csv",
            "reports/names-55.csv", "inputs/hand-names-55.csv",
            "reports/names-60-1990.csv", "reports/names-60-1991.csv",
            "inputs/hand-names-60-1991.csv", "local/round1/rtl00/SYSTEM.PAS"] \
    + [f"inputs/rtl-names-{s}.csv" for s in ALL_SLUGS]


def _probes_of(slug):
    return tuple(p for p in PROBES if p not in NOT_BUILT.get(slug, ()))


def _fp_lines(zeroed):
    """The driver's names.fp as it would be now, with the hash of the repo-relative file
    `zeroed` replaced by zeros (as if that input had changed since WORK/lib was made)."""
    import hashlib

    from tpfidb import rtlnames
    rows = rtlnames.read_rows(ROOT / "inputs" / "hand-names-7x.csv")
    lines = [f"{v},{k},{n}" for v in rtlnames.VERSIONS
             for k, n in sorted(rtlnames.reviewed(rows, v).items())]
    files = list(FP_FILES)
    for s in ALL_SLUGS:
        for p in _probes_of(s):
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
    return all((ROOT / "local" / "build" / s / "OVERLAP" / "SEEDS.csv").exists()
               for s in ALL_SLUGS) \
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


def test_driver_knows_six_versions():
    """Synthetic (no Borland input): the driver's slugs, the 5.0, 5.5 and 1991 library names,
    and their System name CSVs."""
    text = SCRIPT.read_text()
    assert "SLUGS=(50 55 60-1990 60-1991 70 701)" in text
    assert '[50]="5.0"' in text and '[55]="5.5"' in text
    assert "reports/names-50.csv" in text and "inputs/hand-names-50.csv" in text
    assert '[60-1991]="6.0 (6-11-1991)"' in text
    assert "reports/names-55.csv" in text and "inputs/hand-names-55.csv" in text
    assert "reports/names-60-1991.csv" in text and "inputs/hand-names-60-1991.csv" in text


def test_library_gate_expects_six():
    """The combined database must hold one library per version: the gate reads 6."""
    import re
    text = SCRIPT.read_text()
    gates = re.findall(r'\^FIDB \.\*: (\d+) libraries', text)
    assert gates == ["6"], gates


def test_generation_is_r10():
    """The defaults are generation r10 (dist/r10, local/r10, local/ghidra/tpfid10/tpfid10)."""
    text = SCRIPT.read_text()
    assert "\nGEN=r10\n" in text
    r = _run("--help")
    assert "dist/r10/turbo-pascal-real-mode.fidb" in r.stdout and "local/r10" in r.stdout


def _source_fn(name, call, env=None):
    """Run `call` in bash after sourcing just the driver's function `name` (from `name()` to
    the first `}` line), so the function is tested without running the driver."""
    import os
    script = f'source <(sed -n "/^{name}()/,/^}}/p" "$SCRIPT"); {call}'
    e = dict(os.environ, SCRIPT=str(SCRIPT), **(env or {}))
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=e,
                          timeout=60)


def test_probes_of_55_omits_probetv():
    """5.5 has 8 probes (no Turbo Vision, Task 4); 5.0 has 7 (no objects either); every other
    version has all 10."""
    r = _source_fn("probes_of", "probes_of 55")
    assert r.returncode == 0, r.stderr
    got = r.stdout.split()
    assert len(got) == 8 and "PROBETV" not in got and "PROBETVX" not in got, got
    assert got == [p for p in PROBES if p not in ("PROBETV", "PROBETVX")], got
    r = _source_fn("probes_of", "probes_of 50")
    assert r.returncode == 0, r.stderr
    got = r.stdout.split()
    assert got == [p for p in PROBES if p not in ("PROBEOBJ", "PROBETV", "PROBETVX")], got
    for s in SLUGS:
        r = _source_fn("probes_of", f"probes_of {s}")
        assert r.returncode == 0 and r.stdout.split() == list(PROBES), (s, r.stdout, r.stderr)


def test_probes_of_agrees_with_tpprobes_skips():
    """The driver's probe list of each version is tpprobes' list minus what
    `tpprobes --skips SLUG` reports as not built, so step 1 expects exactly the probe builds."""
    for s in ALL_SLUGS:
        r = subprocess.run([str(ROOT / "scripts" / "tpprobes"), "--skips", s],
                           capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, r.stderr
        skipped = {x.split()[2].rstrip(":") for x in r.stdout.splitlines()}
        assert skipped == set(NOT_BUILT.get(s, ())), (s, r.stdout)
        got = _source_fn("probes_of", f"probes_of {s}").stdout.split()
        assert got == list(_probes_of(s)), (s, got)


def test_val_units_50_is_its_own(tmp_path):
    """5.0 is scored like 5.5: with the units of its own library only."""
    work = tmp_path / "work"
    for s, rows in (("50", ["0000:0001,ClrScr,Crt,tpmap", "0000:0002,Exec,Dos,tpmap"]),
                    ("55", ["0000:0001,TView.Init,Views,tpmap"])):
        d = work / "lib" / s / "P"
        d.mkdir(parents=True)
        (d / "NAMES.csv").write_text("address,name,unit,source\n" + "\n".join(rows) + "\n")
    env = {"root": str(ROOT)}
    r = _source_fn("val_units", f'val_units 50 "{work}" X', env)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "Crt,Dos", r.stdout
    r = _source_fn("val_units", f'val_units 55 "{work}" X', env)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "Views", r.stdout


def _guarded(tmp_path, **paths):
    """Run the driver with tmp defaults overridden by `paths` (db/work/project)."""
    a = {"db": tmp_path / "x.fidb", "work": tmp_path / "work", "project": tmp_path / "gh" / "tpfid"}
    a.update(paths)
    return _run("--db", a["db"], "--work", a["work"], "--project", a["project"])


def test_refuses_repo_paths_outside_r10(tmp_path):
    """Review Focus 5: a --db, --work or --project inside the repository but outside its r10
    place (dist/r10, local/r10, local/ghidra/tpfid10) is refused (exit 2) before any other
    check or work: the earlier generations, dist/ top level and the root release files are
    never written. Paths outside the repository (scratch) stay allowed."""
    bad = [{"db": ROOT / "dist" / "r9" / "turbo-pascal-real-mode.fidb"},
           {"db": ROOT / "dist" / "turbo-pascal-real-mode.fidb"},
           {"db": ROOT / "turbo-pascal-real-mode.fidb"},
           {"db": ROOT / "dist" / "r10" / ".." / "r9" / "new.fidb"},
           {"db": ROOT / "local" / "r10" / "x.fidb"},
           {"work": ROOT / "local" / "r9"},
           {"work": ROOT / "local" / "r10x"},
           {"project": ROOT / "local" / "ghidra" / "tpfid9" / "tpfid9"},
           {"project": ROOT / "local" / "r10" / "tpfid10"}]
    for paths in bad:
        for extra in ((), ("--rescore",)):
            a = {"db": tmp_path / "x.fidb", "work": tmp_path / "work",
                 "project": tmp_path / "gh" / "tpfid", **paths}
            r = _run(*extra, "--db", a["db"], "--work", a["work"], "--project", a["project"])
            assert r.returncode == 2, (paths, extra, r.stdout, r.stderr)
            assert "outside the r10" in r.stderr, (paths, r.stderr)
    assert not (tmp_path / "work").exists() and not (tmp_path / "gh").exists()
    assert not (ROOT / "dist" / "r9" / "new.fidb").exists()


def test_r10_paths_pass_the_guard(tmp_path):
    """The r10 places themselves pass the path guard (an existing --db there is then refused
    as existing, exit 3, not as outside r10); checked without writing in the repository."""
    import os
    script = ('source <(sed -n "/^guard_paths()/,/^}/p" "$SCRIPT"); '
              f'root="{ROOT}"; GEN=r10; db="$1"; work="$2"; project="$3"; guard_paths && echo OK')
    for args in ([ROOT / "dist/r10/turbo-pascal-real-mode.fidb", ROOT / "local/r10",
                  ROOT / "local/ghidra/tpfid10/tpfid10"],
                 [ROOT / "dist/r10/sub/x.fidb", ROOT / "local/r10/sub",
                  ROOT / "local/ghidra/tpfid10/other"],
                 [tmp_path / "x.fidb", tmp_path / "w", tmp_path / "p" / "q"]):
        r = subprocess.run(["bash", "-c", script, "guard", *map(str, args)], capture_output=True,
                           text=True, timeout=60, env=dict(os.environ, SCRIPT=str(SCRIPT)))
        assert r.returncode == 0 and r.stdout.strip() == "OK", (args, r.stdout, r.stderr)


def test_val_units_55_is_its_own(tmp_path):
    """5.5 is scored with the units of its own library only (a 5.5 demo's own Objects/Drivers
    are program code); every other version keeps the global list."""
    work = tmp_path / "work"
    for s, rows in (("55", ["0000:0001,ClrScr,Crt,tpmap", "0000:0002,Exec,Dos,tpmap"]),
                    ("60-1990", ["0000:0001,TView.Init,Views,tpmap"])):
        d = work / "lib" / s / "P"
        d.mkdir(parents=True)
        (d / "NAMES.csv").write_text("address,name,unit,source\n" + "\n".join(rows) + "\n")
    env = {"root": str(ROOT)}
    r = _source_fn("val_units", f'val_units 55 "{work}" X', env)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "Crt,Dos", r.stdout
    r = _source_fn("val_units", f'val_units 60-1990 "{work}" X', env)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "X", r.stdout


def test_fingerprint_covers_names_50(tmp_path):
    """The 5.0 System names and their reviewed hand rows are naming inputs too."""
    import pytest
    if not _inputs_present():
        pytest.skip("Borland input absent")
    for f in ("reports/names-50.csv", "inputs/hand-names-50.csv"):
        sub = tmp_path / f.replace("/", "_")
        sub.mkdir()
        _refuses_only(sub, f)


def test_fingerprint_covers_names_55(tmp_path):
    """The 5.5 System names and their reviewed hand rows are naming inputs: a change to
    either after the lib step -> exit 3 naming just that file."""
    import pytest
    if not _inputs_present():
        pytest.skip("Borland input absent")
    for f in ("reports/names-55.csv", "inputs/hand-names-55.csv"):
        sub = tmp_path / f.replace("/", "_")
        sub.mkdir()
        _refuses_only(sub, f)


def _prefs(tmp_path, *files):
    """A synthetic Ghidra config dir: files = (version_dir, text) pairs -> CONFIG/V/preferences."""
    cfg = tmp_path / "config"
    for v, text in files:
        (cfg / v).mkdir(parents=True, exist_ok=True)
        (cfg / v / "preferences").write_text(text)
    return cfg



CLEAN = "#User Preferences\nFID.INACTIVE=\nFID.USER.ADDED=\n"


def test_round1_build_has_one_prefs_check():
    """The prefs check lives only in scripts/ghidra-headless; guard_ghidra calls it."""
    text = SCRIPT.read_text()
    assert "fid_prefs_check()" not in text
    guard = text[text.index("guard_ghidra() {"):]
    guard = guard[:guard.index("\n}")]
    assert "--check-prefs" in guard and "ghidra-headless" in guard


def test_guard_ghidra_exits_1_with_message(tmp_path):
    """guard_ghidra (over GHIDRA_CONFIG) exits 1 with the reason and the offending line."""
    import os
    cfg = _prefs(tmp_path, ("ghidra_12.3_DEV", "FID.USER.ADDED=/x/turbo.fidb\n"))
    script = ('source <(sed -n "/^guard_ghidra()/,/^}/p" "$SCRIPT"); '
              f'root="{ROOT}"; GHIDRA_CONFIG="{cfg}"; guard_ghidra; echo REACHED')
    r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=60,
                       env=dict(os.environ, SCRIPT=str(SCRIPT)))
    assert r.returncode == 1 and "REACHED" not in r.stdout, (r.stdout, r.stderr)
    assert "user FidDb" in r.stderr and "/x/turbo.fidb" in r.stderr, r.stderr
    (cfg / "ghidra_12.3_DEV" / "preferences").write_text(CLEAN)
    r = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=60,
                       env=dict(os.environ, SCRIPT=str(SCRIPT)))
    assert r.returncode == 0 and "REACHED" in r.stdout, (r.stdout, r.stderr)


def test_every_ghidra_step_is_guarded():
    """Synthetic: every Ghidra invocation in the driver (fidimport, ghidra-headless, fidbuild,
    fidmatch) has guard_ghidra within the 3 lines before it, and the startup check runs before
    any work (the first mkdir of WORK)."""
    lines = SCRIPT.read_text().splitlines()
    calls = [i for i, x in enumerate(lines)
             if not x.lstrip().startswith("#") and "--check-prefs" not in x and any(
                 k in x for k in ('scripts/fidimport" --project', 'scripts/ghidra-headless"',
                                  'scripts/fidbuild" --project', 'scripts/fidmatch" --fidb'))]
    assert len(calls) == 4, calls
    for i in calls:
        assert any(x.strip() == "guard_ghidra" for x in lines[max(0, i - 3):i]), lines[i]
    first_work = next(i for i, x in enumerate(lines) if x.startswith('mkdir -p "$work"'))
    assert "guard_ghidra" in [x.strip() for x in lines[:first_work]][-3:], lines[first_work - 3:first_work]


HASH_HDR = "address,name,source,code_units,full_hash\n"


def test_analysis_rows_refuses_analysis_named_functions(tmp_path):
    """Synthetic: a hash export with a source-ANALYSIS row -> rc 1 naming the file and row;
    IMPORTED/DEFAULT rows only -> rc 0. A name with a comma is read as CSV, not split."""
    d = tmp_path / "hashes"
    d.mkdir()
    (d / "55-OVERLAP.csv").write_text(HASH_HDR + "1000:0010,FUN_1000_0010,DEFAULT,9,00aa\n"
                                      '1000:0020,"Crt.X,Y",IMPORTED,9,00bb\n')
    r = _source_fn("analysis_rows", f'analysis_rows "{d}"')
    assert r.returncode == 0 and r.stdout == "", (r.stdout, r.stderr)
    (d / "70-PROBETV.csv").write_text(HASH_HDR + "1000:0030,System.Terminate,ANALYSIS,65,00cc\n")
    r = _source_fn("analysis_rows", f'analysis_rows "{d}"')
    assert r.returncode == 1, (r.stdout, r.stderr)
    assert r.stdout.strip() == "70-PROBETV.csv: 1000:0030,System.Terminate", r.stdout


def test_analysis_gate_runs_after_the_hash_exports():
    """Synthetic: the driver refuses (exit 1) on analysis_rows over WORK/hashes, after the
    ExportFidHashes loop and before fidcollisions."""
    lines = SCRIPT.read_text().splitlines()
    gate = next(i for i, x in enumerate(lines) if 'analysis_rows "$work/hashes"' in x)
    export = max(i for i, x in enumerate(lines) if "ExportFidHashes.java" in x
                 and not x.lstrip().startswith("#"))
    coll = next(i for i, x in enumerate(lines) if x.startswith('"$root/scripts/fidcollisions"'))
    assert export < gate < coll, (export, gate, coll)
    assert "exit 1" in [x.strip() for x in lines[gate:gate + 8]]


def test_fingerprint_covers_rtl_names(tmp_path):
    """Round 3: the reviewed RTL-source name files (six with 5.0) are naming inputs: a change
    to any of them after the lib step -> exit 3 naming just that file."""
    import pytest
    if not _inputs_present():
        pytest.skip("Borland input absent")
    for s in ALL_SLUGS:
        f = f"inputs/rtl-names-{s}.csv"
        sub = tmp_path / f.replace("/", "_")
        sub.mkdir()
        _refuses_only(sub, f)


def test_driver_passes_rtlsrc_for_every_slug(tmp_path):
    """Synthetic: system_args gives every slug --rtlsrc inputs/rtl-names-<slug>.csv (after its
    --tiers or --syspas/--rtl-names flags) and --offset-src with its RTL source (file-routines
    work: the stored-offset seed rule), so steps 1 and 3 name with the reviewed rows; the
    lib step reruns tpnames for every slug (an RTLSRC entry alone triggers it); a missing
    rtl-names file is a usage error before any work."""
    import os
    defs = ('source <(sed -n "/^SLUGS=/,/^OFFSETSRC\\[701\\]=/p;/^system_args()/,/^}/p" '
            '"$SCRIPT"); ')
    for s in ALL_SLUGS:
        r = subprocess.run(["bash", "-c", defs + f"system_args {s}"], capture_output=True,
                           text=True, timeout=60,
                           env=dict(os.environ, SCRIPT=str(SCRIPT), root="/R"))
        assert r.returncode == 0, r.stderr
        got = r.stdout.split("\n")[:-1]
        rtl = "rtl01" if s == "701" else "rtl00"
        assert got[-4:] == ["--rtlsrc", f"/R/inputs/rtl-names-{s}.csv",
                            "--offset-src", f"/R/local/round1/{rtl}"], (s, got)
        first = "--tiers" if s in ("50", "55", "60-1990", "60-1991") else "--syspas"
        assert got[0] == first, (s, got)
    text = SCRIPT.read_text()
    assert '[ -n "${RTLSRC[$s]:-}" ]' in text  # the lib step's rerun condition
    assert 'die "no reviewed RTL-source names at ${RTLSRC[$s]}"' in text


def test_hashes_only_stops_before_the_build():
    """--hashes-only exits 0 right after fidcollisions (step 4b), before step 5's fidbuild;
    it cannot be combined with --rescore (usage, exit 2)."""
    lines = SCRIPT.read_text().splitlines()
    coll = next(i for i, x in enumerate(lines) if x.startswith('"$root/scripts/fidcollisions"'))
    stop = next(i for i, x in enumerate(lines) if x.startswith('if [ "$hashes_only" -eq 1 ]'))
    build = next(i for i, x in enumerate(lines) if 'scripts/fidbuild" --project' in x)
    assert coll < stop < build, (coll, stop, build)
    assert "exit 0" in [x.strip() for x in lines[stop:stop + 4]]
    r = _run("--hashes-only", "--rescore")
    assert r.returncode == 2 and "exclude each other" in r.stderr, r.stderr
