"""Headless Ghidra import + name apply. Slow: run with `uv run pytest -m ghidra`."""
import csv
import subprocess
from pathlib import Path

import pytest

from tpfidb.names import NameRow, qualified, read_names, write_names

ROOT = Path(__file__).resolve().parent.parent
FIX = Path(__file__).parent / "fixtures" / "owlib"
FIDIMPORT = ROOT / "scripts" / "fidimport"
HEADLESS = ROOT / "scripts" / "ghidra-headless"
SCRIPTS = ROOT / "ghidra_scripts"

pytestmark = pytest.mark.ghidra


def _owmap_csv(dest: Path) -> Path:
    out = subprocess.run(
        [str(ROOT / "scripts" / "owmap"), str(FIX / "PROBE.MAP")],
        capture_output=True, text=True, check=True,
    )
    dest.write_text(out.stdout)
    return dest


def _import(tmp_path, names_csv, name="proj", exe="PROBE.EXE", extra=(), ledger=None,
            folder="Lib/Ver/Variant"):
    proj = tmp_path / "ghproj"
    proj.mkdir(exist_ok=True)
    ledger = ledger or tmp_path / f"{name}-ledger.csv"
    r = subprocess.run(
        [str(FIDIMPORT), "--project", f"{proj}/{name}", "--folder", folder,
         "--exe", str(FIX / exe), "--names", str(names_csv), "--ledger", str(ledger), *extra],
        capture_output=True, text=True, timeout=900,
    )
    return r, ledger, proj


def _export(tmp_path, proj, name="proj", prog="PROBE.EXE"):
    out = tmp_path / f"{name}-funcs.csv"
    r = subprocess.run(
        [str(HEADLESS), str(proj), f"{name}/Lib/Ver/Variant", "-process", prog, "-noanalysis", "-readOnly",
         "-scriptPath", str(SCRIPTS), "-postScript", "ExportFunctions.java", str(out)],
        capture_output=True, text=True, timeout=900,
    )
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    assert "SCRIPT ERROR" not in r.stdout + r.stderr
    with open(out, newline="") as f:
        return list(csv.DictReader(f))


def test_apply_probe_names(tmp_path):
    names = _owmap_csv(tmp_path / "names.csv")
    rows = read_names(names)
    assert len(rows) >= 13
    r, ledger, proj = _import(tmp_path, names)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]

    funcs = {f["address"]: f for f in _export(tmp_path, proj)}
    for row in rows:
        f = funcs[row.address]
        assert f["name"] == qualified(row), (row, f)
        assert f["source"] == "IMPORTED", (row, f)
    with open(ledger, newline="") as f:
        led = list(csv.DictReader(f))
    assert len(led) == len(rows)
    # Every PROBE row must land on a function auto-analysis already found: created == 0.
    # With a wrong load segment ApplyNames would CREATE functions at the wrong addresses.
    assert all(row["created"] == "0" for row in led), led
    assert list(led[0])[:4] == ["address", "old_name", "new_name", "created"]


def test_apply_conflicts(tmp_path):
    rows = read_names(_owmap_csv(tmp_path / "base.csv"))
    by = {r.name: r for r in rows}
    # a_fill's body is 1000:00b9..00de: 1000:00c0 lies strictly inside it.
    mid = NameRow("1000:00c0", "mid", "lib_a", "test")
    # a second, different address claiming a_add's qualified name.
    dup = NameRow(by["a_neg"].address, "a_add", "lib_a", "test")
    good = [by["a_add"], by["a_fill"]]
    names = tmp_path / "conf.csv"
    write_names(good + [mid, dup], names)

    r, ledger, proj = _import(tmp_path, names)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    with open(ledger, newline="") as f:
        led = {row["address"]: row for row in csv.DictReader(f)}
    assert len(led) == 4
    assert led["1000:00c0"]["created"] == "0"
    assert led["1000:00c0"]["note"].startswith("skipped: inside body of")
    assert led[dup.address]["created"] == "0"
    assert led[dup.address]["note"].startswith("skipped: duplicate name")

    funcs = {f["address"]: f for f in _export(tmp_path, proj)}
    assert funcs[by["a_add"].address]["name"] == "lib_a.a_add"
    assert "1000:00c0" not in funcs  # no function was carved out of a_fill
    assert funcs[dup.address]["name"] != "lib_a.a_add"  # left alone


def test_apply_probe_names_no_analysis(tmp_path):
    """Without analysis every row takes the create path; the count bracket must balance."""
    names = _owmap_csv(tmp_path / "names.csv")
    rows = read_names(names)
    r, ledger, proj = _import(tmp_path, names, extra=["--no-analysis"])
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    with open(ledger, newline="") as f:
        led = list(csv.DictReader(f))
    assert len(led) == len(rows)
    assert all(row["created"] == "1" for row in led), led
    funcs = {f["address"]: f for f in _export(tmp_path, proj)}
    for row in rows:
        assert funcs[row.address]["name"] == qualified(row)
        assert funcs[row.address]["source"] == "IMPORTED"


def _program_names(proj, name="proj"):
    idx = proj / f"{name}.rep" / "idata" / "~index.dat"
    return idx.read_text(errors="replace") if idx.exists() else ""


def test_failed_apply_rolls_back_new_project(tmp_path):
    bad = tmp_path / "bad.csv"
    bad.write_text("not,the,right,header\n1000:0000,x,u,t\n")
    ledger = tmp_path / "led.csv"
    r, ledger, proj = _import(tmp_path, bad, ledger=ledger)
    assert r.returncode == 1, r.stdout[-2000:] + r.stderr[-2000:]
    assert "log kept at" in r.stderr
    # project created by this run is gone (only the lock file beside it may remain)
    assert [p.name for p in proj.iterdir()] == [".proj.fidimport.lock"]
    assert not ledger.exists()


def test_failed_apply_rolls_back_program_in_existing_project(tmp_path):
    good = _owmap_csv(tmp_path / "names.csv")
    r, ledger, proj = _import(tmp_path, good)
    assert r.returncode == 0, r.stderr[-2000:]
    before = ledger.read_text()
    assert "PROBE.EXE" in _program_names(proj)

    bad = tmp_path / "bad.csv"
    bad.write_text("not,the,right,header\n")
    r2, _, _ = _import(tmp_path, bad, exe="HELD.EXE", ledger=ledger)
    assert r2.returncode == 1, r2.stdout[-2000:] + r2.stderr[-2000:]
    idx = _program_names(proj)
    assert "HELD.EXE" not in idx and "PROBE.EXE" in idx
    assert ledger.read_text() == before

    # an existing program is refused up front, exit 2, nothing touched
    r3, _, _ = _import(tmp_path, good, ledger=ledger)
    assert r3.returncode == 3
    assert "already exists" in r3.stderr
    assert ledger.read_text() == before


def test_same_program_in_two_folders_imports(tmp_path):
    """The existence check is folder-scoped: PROBE.EXE under a second folder is allowed,
    and the same folder is still refused (exit 3)."""
    names = _owmap_csv(tmp_path / "names.csv")
    r1, ledger1, proj = _import(tmp_path, names, folder="Lib/V1/default")
    assert r1.returncode == 0, r1.stdout[-2000:] + r1.stderr[-2000:]
    ledger2 = tmp_path / "led2.csv"
    r2, _, _ = _import(tmp_path, names, folder="Lib/V2/default", ledger=ledger2)
    assert r2.returncode == 0, r2.stdout[-2000:] + r2.stderr[-2000:]
    r3, _, _ = _import(tmp_path, names, folder="Lib/V2/default", ledger=ledger2)
    assert r3.returncode == 3, r3.stderr[-1000:]
    for folder in ("V1", "V2"):
        out = tmp_path / f"funcs-{folder}.csv"
        r = subprocess.run(
            [str(HEADLESS), str(proj), f"proj/Lib/{folder}/default", "-process", "PROBE.EXE",
             "-noanalysis", "-readOnly", "-scriptPath", str(SCRIPTS),
             "-postScript", "ExportFunctions.java", str(out)],
            capture_output=True, text=True, timeout=900,
        )
        assert r.returncode == 0 and out.exists(), r.stdout[-2000:]


def test_second_row_at_same_address_is_skipped(tmp_path):
    rows = read_names(_owmap_csv(tmp_path / "base.csv"))
    by = {r.name: r for r in rows}
    first = by["a_add"]
    second = NameRow(first.address, "other_name", "lib_a", "test")
    names = tmp_path / "dupaddr.csv"
    write_names([first, second], names)
    r, ledger, proj = _import(tmp_path, names)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    with open(ledger, newline="") as f:
        led = list(csv.DictReader(f))
    assert len(led) == 2
    assert led[0]["new_name"] == "lib_a.a_add"
    assert led[1]["note"] == "skipped: address already named lib_a.a_add"
    assert led[1]["new_name"] == ""
    funcs = {f["address"]: f for f in _export(tmp_path, proj)}
    assert funcs[first.address]["name"] == "lib_a.a_add"
