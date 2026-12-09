"""Headless FidDb build. Slow: run with `uv run pytest -m ghidra -v`."""
import re
import subprocess
from pathlib import Path

import pytest

from tpfidb.names import qualified, read_names

ROOT = Path(__file__).resolve().parent.parent
FIX = Path(__file__).parent / "fixtures" / "owlib"
FIDIMPORT = ROOT / "scripts" / "fidimport"
FIDBUILD = ROOT / "scripts" / "fidbuild"
HEADLESS = ROOT / "scripts" / "ghidra-headless"
SCRIPTS = ROOT / "ghidra_scripts"

pytestmark = pytest.mark.ghidra

MIN_SIZE_BYTES = 16
LANGUAGE = "x86:LE:16:Real Mode"
SUMMARY = re.compile(
    r"^FIDB (?P<path>\S+): (?P<libs>\d+) libraries, (?P<funcs>\d+) functions"
    r" \(excluded: (?P<nonimp>\d+) non-imported, (?P<other>\d+) other-unit,"
    r" (?P<short>\d+) too-short, (?P<dup>\d+) duplicate, (?P<thunk>\d+) thunk,"
    r" (?P<coll>\d+) collision\)$"
)

# Library functions FID refuses to learn, and why. Measured on the first green run: FID's
# FAILS_MINIMUM_SHORTHASH_LENGTH drops bodies of fewer than 4 code units, and these three
# bodies are 3, 3 and 2 bytes (a_add, a_neg: add/neg + ret; b_inc: inc + ret) in ExportFunctions.
FID_SKIPPED: dict[str, str] = {
    "lib_a.a_add": "too short (3-byte body)",
    "lib_a.a_neg": "too short (3-byte body)",
    "lib_b.b_inc": "too short (2-byte body)",
}


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    """PROBE.EXE imported as OWFixture/1.0/default with names applied, then fidbuild --units."""
    tmp = tmp_path_factory.mktemp("fidbuild")
    names = tmp / "names.csv"
    out = subprocess.run(
        [str(ROOT / "scripts" / "owmap"), str(FIX / "PROBE.MAP")],
        capture_output=True, text=True, check=True,
    )
    names.write_text(out.stdout)
    proj = tmp / "ghproj"
    proj.mkdir()
    r = subprocess.run(
        [str(FIDIMPORT), "--project", f"{proj}/p", "--folder", "OWFixture/1.0/default",
         "--exe", str(FIX / "PROBE.EXE"), "--names", str(names), "--ledger", str(tmp / "led.csv")],
        capture_output=True, text=True, timeout=900,
    )
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    fidb = tmp / "probe.fidb"
    r = subprocess.run(
        [str(FIDBUILD), "--project", f"{proj}/p", "--root", "/", "--out", str(fidb),
         "--units", "lib_a,lib_b"],
        capture_output=True, text=True, timeout=900,
    )
    return {"tmp": tmp, "proj": proj, "fidb": fidb, "run": r, "rows": read_names(names)}


def _dump(proj: Path, fidb: Path):
    r = subprocess.run(
        [str(HEADLESS), str(proj), "p", "-readOnly", "-noanalysis", "-scriptPath", str(SCRIPTS),
         "-preScript", "ListFidDb.java", str(fidb)],
        capture_output=True, text=True, timeout=900,
    )
    text = r.stdout + r.stderr
    assert r.returncode == 0 and "LISTFIDDB OK" in text, text[-3000:]
    libs, funcs = [], []
    for line in text.splitlines():
        # headless prefixes script output: "INFO  ListFidDb.java> FIDFUNC<TAB>..."
        line = re.sub(r"^.*?(?=FID(?:LIB|FUNC)\t)", "", line)
        line = re.sub(r" \(GhidraScript\)\s*$", "", line)
        parts = line.split("\t")
        if parts[0] == "FIDLIB":
            libs.append(tuple(parts[1:]))
        elif parts[0] == "FIDFUNC":
            funcs.append(tuple(parts[1:]))
    return libs, funcs


def test_build_fixture_fidb(built):
    r = built["run"]
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    fidb = built["fidb"]
    assert fidb.is_file() and fidb.stat().st_size > 0
    m = SUMMARY.match(r.stdout.strip().splitlines()[-1])
    assert m, r.stdout
    assert m["path"] == str(fidb)
    assert int(m["libs"]) == 1
    lib_rows = [x for x in built["rows"] if x.unit in ("lib_a", "lib_b")]
    assert len(lib_rows) >= 12
    # lower bound from the brief: at least the library functions that are not tiny. The
    # exact set is asserted below; this is the coarse gate.
    assert int(m["funcs"]) >= len(lib_rows) - len(FID_SKIPPED)
    assert int(m["other"]) == 1  # probe.main was kept out by --units
    assert int(m["short"]) == len(FID_SKIPPED)
    assert int(m["nonimp"]) == 10  # the ten FUN_xxx functions of the C runtime
    assert int(m["thunk"]) == 1  # `entry`, a 2-byte IMPORTED thunk: rejected before the filter
    assert int(m["dup"]) == 0
    # no leftovers beside the output
    assert sorted(p.name for p in fidb.parent.glob("*.fidb")) == ["probe.fidb"]


def test_fidb_contents_exact(built):
    assert built["run"].returncode == 0
    libs, funcs = _dump(built["proj"], built["fidb"])
    assert libs == [("OWFixture", "1.0", "default", LANGUAGE)]
    names = sorted(f[1] for f in funcs)
    expected = sorted(
        qualified(r) for r in built["rows"]
        if r.unit in ("lib_a", "lib_b") and qualified(r) not in FID_SKIPPED
    )
    assert names == expected, (names, expected)
    assert not any(n.startswith("FUN_") for n in names)
    assert "probe.main" not in names
    assert {f[0] for f in funcs} == {"OWFixture:1.0:default"}


def test_second_build_refuses_existing_out(built):
    assert built["run"].returncode == 0
    fidb = built["fidb"]
    before = (fidb.stat().st_size, fidb.stat().st_mtime_ns)
    r = subprocess.run(
        [str(FIDBUILD), "--project", f"{built['proj']}/p", "--root", "/", "--out", str(fidb)],
        capture_output=True, text=True, timeout=60,
    )
    assert r.returncode == 3, r.stdout + r.stderr
    assert "building from" not in r.stderr  # refused before Ghidra was launched
    assert (fidb.stat().st_size, fidb.stat().st_mtime_ns) == before


def test_default_units_includes_every_imported_function(built):
    """Without --units every IMPORTED function enters, probe.main included."""
    assert built["run"].returncode == 0
    out = built["tmp"] / "all.fidb"
    r = subprocess.run(
        [str(FIDBUILD), "--project", f"{built['proj']}/p", "--root", "/", "--out", str(out)],
        capture_output=True, text=True, timeout=900,
    )
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    m = SUMMARY.match(r.stdout.strip().splitlines()[-1])
    assert m and int(m["other"]) == 0
    _, funcs = _dump(built["proj"], out)
    assert "probe.main" in {f[1] for f in funcs}


def test_failed_build_leaves_nothing(built):
    """A root with no depth-3 libraries fails (exit 1) and leaves no file at --out."""
    assert built["run"].returncode == 0
    out = built["tmp"] / "bad.fidb"
    r = subprocess.run(
        [str(FIDBUILD), "--project", f"{built['proj']}/p", "--root", "/OWFixture", "--out", str(out)],
        capture_output=True, text=True, timeout=900,
    )
    assert r.returncode == 1, r.stdout[-2000:] + r.stderr[-2000:]
    assert "log kept at" in r.stderr
    assert not out.exists()
    assert not list(built["tmp"].glob("bad.fidb*"))


def test_empty_units_is_usage_error(built):
    assert built["run"].returncode == 0
    for bad in ("", " , "):
        r = subprocess.run(
            [str(FIDBUILD), "--project", f"{built['proj']}/p", "--root", "/",
             "--out", str(built["tmp"] / "e.fidb"), "--units", bad],
            capture_output=True, text=True, timeout=60,
        )
        assert r.returncode == 2, r.stdout + r.stderr
        assert "building from" not in r.stderr
    assert not (built["tmp"] / "e.fidb").exists()


@pytest.mark.parametrize("units,missing", [("nope", "nope"), ("lib_a,nope", "nope")])
def test_unit_with_no_functions_fails(built, units, missing):
    assert built["run"].returncode == 0
    out = built["tmp"] / f"z-{units.replace(',', '_')}.fidb"
    r = subprocess.run(
        [str(FIDBUILD), "--project", f"{built['proj']}/p", "--root", "/", "--out", str(out),
         "--units", units],
        capture_output=True, text=True, timeout=900,
    )
    assert r.returncode == 1, r.stdout[-2000:] + r.stderr[-2000:]
    assert "BUILDFIDDB FAILED" in r.stderr
    assert missing in r.stderr.split("BUILDFIDDB FAILED")[1].splitlines()[0]
    assert not out.exists()


def _hashes(proj: Path, out: Path):
    r = subprocess.run(
        [str(HEADLESS), str(proj), "p/OWFixture/1.0/default", "-process", "PROBE.EXE",
         "-noanalysis", "-readOnly", "-scriptPath", str(SCRIPTS), "-postScript",
         "ExportFidHashes.java", str(out)],
        capture_output=True, text=True, timeout=900,
    )
    assert r.returncode == 0 and "EXPORTFIDHASHES OK" in r.stdout + r.stderr, r.stdout[-3000:]
    import csv
    return list(csv.DictReader(out.open()))


def test_exclude_keeps_exactly_the_listed_name_and_hash_out(built):
    """fidbuild --exclude (library<TAB>name<TAB>full_hash, from fidcollisions): the listed
    (library, name, hash) does not enter; a listed name with another hash does."""
    assert built["run"].returncode == 0
    rows = _hashes(built["proj"], built["tmp"] / "hashes.csv")
    by = {x["name"]: x for x in rows}
    assert by["lib_a.a_sum"]["source"] == "IMPORTED" and len(by["lib_a.a_sum"]["full_hash"]) == 16
    assert any(x["source"] == "DEFAULT" for x in rows)  # unnamed functions are listed too
    lib = "OWFixture/1.0/default"
    excl = built["tmp"] / "exclude.tsv"
    excl.write_text(f"{lib}\tlib_a.a_sum\t{by['lib_a.a_sum']['full_hash']}\n"
                    f"{lib}\tlib_b.b_max\t0000000000000000\n")
    out = built["tmp"] / "excl.fidb"
    r = subprocess.run(
        [str(FIDBUILD), "--project", f"{built['proj']}/p", "--root", "/", "--out", str(out),
         "--units", "lib_a,lib_b", "--exclude", str(excl)],
        capture_output=True, text=True, timeout=900,
    )
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    m = SUMMARY.match(r.stdout.strip().splitlines()[-1])
    assert m and int(m["coll"]) == 1, r.stdout
    _, funcs = _dump(built["proj"], out)
    names = {f[1] for f in funcs}
    assert "lib_a.a_sum" not in names and "lib_b.b_max" in names


def test_exclude_file_must_exist(built):
    r = subprocess.run(
        [str(FIDBUILD), "--project", f"{built['proj']}/p", "--root", "/",
         "--out", str(built["tmp"] / "q.fidb"), "--exclude", str(built["tmp"] / "nope.tsv")],
        capture_output=True, text=True, timeout=60,
    )
    assert r.returncode == 2 and "building from" not in r.stderr


def test_unit_emptied_only_by_exclusion_is_not_an_error(built):
    """--units checks for typos (a unit with no functions fails); a unit whose every function
    was excluded as a collision (round 1: Printer, only @init) is not one."""
    assert built["run"].returncode == 0
    rows = _hashes(built["proj"], built["tmp"] / "hashes2.csv")
    lib = "OWFixture/1.0/default"
    b = [x for x in rows if x["name"].startswith("lib_b.") and x["full_hash"]]
    excl = built["tmp"] / "exclude-b.tsv"
    excl.write_text("".join(f"{lib}\t{x['name']}\t{x['full_hash']}\n" for x in b))
    out = built["tmp"] / "excl-b.fidb"
    r = subprocess.run(
        [str(FIDBUILD), "--project", f"{built['proj']}/p", "--root", "/", "--out", str(out),
         "--units", "lib_a,lib_b", "--exclude", str(excl)],
        capture_output=True, text=True, timeout=900,
    )
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    _, funcs = _dump(built["proj"], out)
    assert not any(f[1].startswith("lib_b.") for f in funcs)


def test_libraries_selects_listed_library(built):
    """--libraries builds only the listed family/version/variant folders."""
    assert built["run"].returncode == 0
    out = built["tmp"] / "only.fidb"
    r = subprocess.run(
        [str(FIDBUILD), "--project", f"{built['proj']}/p", "--root", "/", "--out", str(out),
         "--units", "lib_a,lib_b", "--libraries", "OWFixture/1.0/default"],
        capture_output=True, text=True, timeout=900,
    )
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    m = SUMMARY.match(r.stdout.strip().splitlines()[-1])
    assert m and int(m["libs"]) == 1
    libs, _ = _dump(built["proj"], out)
    assert libs == [("OWFixture", "1.0", "default", LANGUAGE)]


def test_libraries_unknown_library_fails(built):
    """A --libraries entry naming no library folder is an error, never a silent skip."""
    assert built["run"].returncode == 0
    out = built["tmp"] / "nolib.fidb"
    r = subprocess.run(
        [str(FIDBUILD), "--project", f"{built['proj']}/p", "--root", "/", "--out", str(out),
         "--libraries", "OWFixture/1.0/default,Nope/1/x"],
        capture_output=True, text=True, timeout=900,
    )
    assert r.returncode == 1 and "Nope/1/x" in r.stderr, r.stdout[-2000:] + r.stderr[-2000:]
    assert not out.exists()


def test_libraries_empty_is_usage_error(built):
    r = subprocess.run(
        [str(FIDBUILD), "--project", f"{built['proj']}/p", "--root", "/",
         "--out", str(built["tmp"] / "le.fidb"), "--libraries", " , "],
        capture_output=True, text=True, timeout=60,
    )
    assert r.returncode == 2 and "building from" not in r.stderr
