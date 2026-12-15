"""Repository layout: the data lives under `data/`, and only the build tooling ships.

`inputs/` and `reports/` moved to `data/inputs/` and `data/reports/`. A script that still
names the old paths would fail only when the build reaches it, so every tracked text file is
checked for them here. A module the kept scripts import but the tree no longer holds would
fail only on the path that loads it, so every kept script and every `src/tpfidb` module is
imported here too.
"""

import importlib
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SELF = "tests/test_layout.py"

# The build's scripts. The Python ones are imported by running `--help`.
KEPT_SCRIPTS = ["tpprobes", "tpcompile", "tpnames", "tpheldout", "fidimport", "fidcollisions",
                "fidbuild", "tpprotos", "ghidra-headless", "install-toolchain", "build"]

# The old top-level data paths, as a path reference: not preceded by a
# word character or `/`, so `data/inputs/` is not a hit.
OLD_PATH = re.compile(r"(?<![\w/])(inputs|reports)/")
# ...and `$root/inputs/`, which OLD_PATH cannot see because of its `/` lookbehind.
OLD_PATH_ROOTED = re.compile(r"(?<!data/)\b(inputs|reports)/")
# ...and a path built from parts, `ROOT / "inputs" / ...`, unless `"data" /` comes first.
OLD_PATH_QUOTED = re.compile(r"(?<![\"']data[\"'] / )[\"'](inputs|reports)[\"']")

# Files under data/ that may mention the old paths as prose: {path: reason}.
_EVIDENCE = ("a reviewed evidence cell cites a working file by its pre-move path ({}); the "
             "reviewed build input is kept byte-for-byte rather than edited")
DATA_ALLOWLIST: dict[str, str] = {
    "data/inputs/rtl-names-50.csv": _EVIDENCE.format("inputs/align-inserts.csv"),
    "data/inputs/rtl-names-55.csv": _EVIDENCE.format("inputs/align-inserts.csv"),
    "data/inputs/rtl-names-60-1990.csv":
        _EVIDENCE.format("inputs/align-inserts.csv, reports/derived-names.md"),
    "data/inputs/rtl-names-60-1991.csv":
        _EVIDENCE.format("inputs/align-inserts.csv, reports/derived-names.md"),
    "data/inputs/fid-twins-40.csv": _EVIDENCE.format(
        "reports/names-<slug>.csv, inputs/rtl-names-<slug>.csv, inputs/hand-names-7x.csv"),
}

DROPPED = ["docs/superpowers", "notes", "inputs", "reports", "tests/fixtures/owlib"]


def _tracked() -> list[str]:
    out = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z"], capture_output=True,
                         check=True).stdout
    return [p for p in out.decode().split("\0") if p]


def _text(path: str) -> str | None:
    f = ROOT / path
    if not f.is_file():
        return None
    data = f.read_bytes()
    if b"\0" in data:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def test_no_old_data_paths():
    hits = []
    for path in _tracked():
        if path == SELF or path in DATA_ALLOWLIST:
            continue
        text = _text(path)
        if text is None:
            continue
        for n, line in enumerate(text.splitlines(), 1):
            if any(r.search(line) for r in (OLD_PATH, OLD_PATH_ROOTED, OLD_PATH_QUOTED)):
                hits.append(f"{path}:{n}: {line.strip()[:120]}")
    assert not hits, "old inputs/ or reports/ paths:\n" + "\n".join(hits)


def test_data_allowlist_entries_exist_and_have_reasons():
    tracked = set(_tracked())
    for path, reason in DATA_ALLOWLIST.items():
        assert path.startswith("data/") and path in tracked, path
        assert reason.strip(), path


def test_kept_scripts_import():
    for name in KEPT_SCRIPTS:
        s = ROOT / "scripts" / name
        assert s.is_file(), f"kept script missing: scripts/{name}"
        first = s.read_text().splitlines()[0]
        if "uv run --script" not in first:
            continue
        r = subprocess.run(["uv", "run", "--script", str(s), "--help"], capture_output=True,
                           text=True, cwd=ROOT, timeout=300)
        out = r.stdout + r.stderr
        assert "ModuleNotFoundError" not in out and "ImportError" not in out, f"{name}:\n{out}"
        assert r.returncode in (0, 2), f"{name}: exit {r.returncode}\n{out}"


def test_src_modules_import():
    for f in sorted((ROOT / "src" / "tpfidb").glob("*.py")):
        mod = "tpfidb" if f.stem == "__init__" else f"tpfidb.{f.stem}"
        importlib.import_module(mod)


def test_no_dropped_paths():
    tracked = _tracked()
    present = [d for d in DROPPED if any(p == d or p.startswith(d + "/") for p in tracked)]
    assert not present, f"dropped paths still tracked: {present}"


# --- the release in fidb/, the license and the README -------------------------------------------

FIDB = ROOT / "fidb"
RELEASE = sorted([
    "turbo-pascal-real-mode.fidb", "turbo-pascal-5-real-mode.fidb",
    "turbo-pascal-6.0-real-mode.fidb", "turbo-pascal-7-real-mode.fidb",
    "turbo-pascal-4-real-mode.fidb",
    *(f"turbo-pascal-{v}-real-mode.{ext}"
      for v in ("4.0", "5.0", "5.5", "6.0-1990", "6.0-1991", "7.0", "7.01")
      for ext in ("gdt", "prototypes.json"))])


def test_release_complete():
    assert sorted(p.name for p in FIDB.iterdir()) == RELEASE
    r11 = ROOT / "dist" / "r11"
    if r11.is_dir():
        assert sorted(p.name for p in r11.iterdir()) == RELEASE


def test_release_matches_dist():
    r11 = ROOT / "dist" / "r11"
    if not r11.is_dir():
        pytest.skip("no dist/r11")
    for name in RELEASE:
        assert (FIDB / name).read_bytes() == (r11 / name).read_bytes(), name


def test_release_is_tracked_and_nothing_else_is():
    """fidb/ is the only place a database file is tracked; elsewhere they stay ignored."""
    tracked = subprocess.run(["git", "ls-files"], capture_output=True, text=True, cwd=ROOT,
                             check=True).stdout.splitlines()
    db = [p for p in tracked if p.endswith((".fidb", ".gdt", ".prototypes.json"))]
    assert sorted(db) == [f"fidb/{n}" for n in RELEASE]
    probe = ["x.fidb", "sub/x.gdt", "x.prototypes.json", "fidb/sub/x.fidb"]
    r = subprocess.run(["git", "check-ignore", *probe], capture_output=True, text=True, cwd=ROOT)
    assert sorted(r.stdout.split()) == sorted(probe)


def test_license_is_mit():
    text = (ROOT / "LICENSE").read_text()
    assert text.startswith("MIT License")
    assert "Permission is hereby granted, free of charge" in text
    assert "<year>" not in text and "<copyright holders>" not in text


README_SECTIONS = ["Use the databases in Ghidra", "Apply the prototypes", "Known issues",
                   "Which version does my program use", "Rebuild",
                   "How names are decided", "License"]


def test_readme_sections():
    headings = [line[3:].strip() for line in (ROOT / "README.md").read_text().splitlines()
                if line.startswith("## ")]
    assert [h for h in headings if h in README_SECTIONS] == README_SECTIONS
