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


def _import(tmp_path, names_csv, name="proj"):
    proj = tmp_path / "ghproj"
    proj.mkdir(exist_ok=True)
    ledger = tmp_path / f"{name}-ledger.csv"
    r = subprocess.run(
        [str(FIDIMPORT), "--project", f"{proj}/{name}", "--folder", "Lib/Ver/Variant",
         "--exe", str(FIX / "PROBE.EXE"), "--names", str(names_csv), "--ledger", str(ledger)],
        capture_output=True, text=True, timeout=900,
    )
    return r, ledger, proj


def _export(tmp_path, proj, name="proj"):
    out = tmp_path / f"{name}-funcs.csv"
    r = subprocess.run(
        [str(HEADLESS), str(proj), f"{name}/Lib/Ver/Variant", "-process", "PROBE.EXE", "-noanalysis", "-readOnly",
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
