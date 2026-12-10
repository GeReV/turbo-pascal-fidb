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
ALL_SLUGS = ("55",) + SLUGS
PROBES = ("OVERLAP", "PROBE87", "PROBE87-87", "PROBEOVR", "PROBEOBJ", "PROBETXT", "PROBEUNI",
          "PROBETV", "PROBE7X")
# the non-probe naming inputs, in the driver's order
FP_FILES = ["reports/names-55.csv", "inputs/hand-names-55.csv",
            "reports/names-60-1990.csv", "reports/names-60-1991.csv",
            "inputs/hand-names-60-1991.csv", "local/round1/rtl00/SYSTEM.PAS"] \
    + [f"inputs/rtl-names-{s}.csv" for s in ("55", "60-1990", "60-1991", "70", "701")]


def _probes_of(slug):
    return tuple(p for p in PROBES if not (slug == "55" and p == "PROBETV"))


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


def test_driver_knows_five_versions():
    """Synthetic (no Borland input): the driver's slugs, the 5.5 and 1991 library names, and
    their System name CSVs."""
    text = SCRIPT.read_text()
    assert "SLUGS=(55 60-1990 60-1991 70 701)" in text
    assert '[55]="5.5"' in text
    assert '[60-1991]="6.0 (6-11-1991)"' in text
    assert "reports/names-55.csv" in text and "inputs/hand-names-55.csv" in text
    assert "reports/names-60-1991.csv" in text and "inputs/hand-names-60-1991.csv" in text


def test_library_gate_expects_five():
    """The combined database must hold one library per version: the gate reads 5."""
    import re
    text = SCRIPT.read_text()
    gates = re.findall(r'\^FIDB \.\*: (\d+) libraries', text)
    assert gates == ["5"], gates


def _source_fn(name, call, env=None):
    """Run `call` in bash after sourcing just the driver's function `name` (from `name()` to
    the first `}` line), so the function is tested without running the driver."""
    import os
    script = f'source <(sed -n "/^{name}()/,/^}}/p" "$SCRIPT"); {call}'
    e = dict(os.environ, SCRIPT=str(SCRIPT), **(env or {}))
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=e,
                          timeout=60)


def test_probes_of_55_omits_probetv():
    """5.5 has 8 probes (no Turbo Vision, Task 4); every other version has all 9."""
    r = _source_fn("probes_of", "probes_of 55")
    assert r.returncode == 0, r.stderr
    got = r.stdout.split()
    assert len(got) == 8 and "PROBETV" not in got, got
    assert got == [p for p in PROBES if p != "PROBETV"], got
    for s in SLUGS:
        r = _source_fn("probes_of", f"probes_of {s}")
        assert r.returncode == 0 and r.stdout.split() == list(PROBES), (s, r.stdout, r.stderr)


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


def test_fid_prefs_check_refuses_a_user_fidb(tmp_path):
    """Synthetic: a non-blank FID.USER.ADDED in any version's prefs refuses (rc 1, the line
    printed); blank, separator-only, commented or FID.INACTIVE-only prefs pass."""
    ok = [CLEAN, "FID.USER.ADDED=  ;  \n", "#FID.USER.ADDED=/x.fidb\nFID.USER.ADDED=\n",
          "  # FID.USER.ADDED=/x.fidb\n", "\t!FID.USER.ADDED=/x.fidb\n",
          "FID.INACTIVE=/x.fidb\nFID.USER.ADDED=\n", "OTHER=1\n"]
    bad = ["FID.USER.ADDED=$USER_HOME/x.fidb\n", "FID.USER.ADDED = /x.fidb\n",
           "FID.USER.ADDED:/x.fidb;/y.fidb\n", "FID.INACTIVE=\nFID.USER.ADDED=/x.fidb",
           # java.util.Properties: leading whitespace is skipped, and a # after the first
           # character is part of the value, not a comment
           "  FID.USER.ADDED=/x/a#b.fidb\n", "\tFID.USER.ADDED=/x.fidb\n"]
    for i, text in enumerate(ok):
        cfg = _prefs(tmp_path / f"ok{i}", ("ghidra_12.3_DEV", text))
        r = _source_fn("fid_prefs_check", f'fid_prefs_check "{cfg}"')
        assert r.returncode == 0 and r.stdout == "", (text, r.stdout, r.stderr)
    for i, text in enumerate(bad):
        cfg = _prefs(tmp_path / f"bad{i}", ("ghidra_12.3_DEV", text))
        r = _source_fn("fid_prefs_check", f'fid_prefs_check "{cfg}"')
        assert r.returncode == 1, (text, r.stdout, r.stderr)
        assert "FID.USER.ADDED" in r.stdout and "preferences" in r.stdout, r.stdout
    # any version directory counts, and no prefs at all passes
    cfg = _prefs(tmp_path / "two", ("ghidra_12.2_PUBLIC", CLEAN),
                 ("ghidra_12.3_DEV", "FID.USER.ADDED=/x.fidb\n"))
    assert _source_fn("fid_prefs_check", f'fid_prefs_check "{cfg}"').returncode == 1
    r = _source_fn("fid_prefs_check", f'fid_prefs_check "{tmp_path / "none"}"')
    assert r.returncode == 0, r.stderr


def test_guard_ghidra_exits_1_with_message(tmp_path):
    """guard_ghidra (over GHIDRA_CONFIG) exits 1 with the reason and the offending line."""
    import os
    cfg = _prefs(tmp_path, ("ghidra_12.3_DEV", "FID.USER.ADDED=/x/turbo.fidb\n"))
    script = ('source <(sed -n "/^fid_prefs_check()/,/^}/p;/^guard_ghidra()/,/^}/p" "$SCRIPT"); '
              f'GHIDRA_CONFIG="{cfg}"; guard_ghidra; echo REACHED')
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
             if not x.lstrip().startswith("#") and any(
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
    """Round 3: the five reviewed RTL-source name files are naming inputs: a change to any of
    them after the lib step -> exit 3 naming just that file."""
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
    --tiers or --syspas/--rtl-names flags), so steps 1 and 3 name with the reviewed rows; the
    lib step reruns tpnames for every slug (an RTLSRC entry alone triggers it); a missing
    rtl-names file is a usage error before any work."""
    import os
    defs = ('source <(sed -n "/^SLUGS=/,/RTLSRC\\[\\$s\\]=/p;/^system_args()/,/^}/p" '
            '"$SCRIPT"); ')
    for s in ALL_SLUGS:
        r = subprocess.run(["bash", "-c", defs + f"system_args {s}"], capture_output=True,
                           text=True, timeout=60,
                           env=dict(os.environ, SCRIPT=str(SCRIPT), root="/R"))
        assert r.returncode == 0, r.stderr
        got = r.stdout.split("\n")[:-1]
        assert got[-2:] == ["--rtlsrc", f"/R/inputs/rtl-names-{s}.csv"], (s, got)
        first = "--tiers" if s in ("55", "60-1990", "60-1991") else "--syspas"
        assert got[0] == first, (s, got)
    text = SCRIPT.read_text()
    assert '[ -n "${RTLSRC[$s]:-}" ]' in text  # the lib step's rerun condition
    assert 'die "no reviewed RTL-source names at ${RTLSRC[$s]}"' in text
