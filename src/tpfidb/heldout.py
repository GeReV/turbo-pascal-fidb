"""heldout: pick the held-out programs from a TP install's shipped demo sources.

Why it exists: the accuracy measure scores the database on Borland's own demo PROGRAMS (never the probes,
never our code, never a real target). A source is a program when its first token, comments
skipped, is `program`, or when it has no `unit NAME;` heading at all (a headerless main
program). Units, and sources that are neither, are not.

`tpmap_truth` is the TP 4.0 held-out truth rule for TPMAP maps (see there).

`staged_sources` lists the install's .PAS files a held-out build may see: every one except
a unit shipped as a .TPU too (e.g. 6.0's APP.PAS beside APP.TPU), so `TPC /B` links
Borland's shipped TPU, as a user's program would, instead of rebuilding it from source.
"""
import re
from dataclasses import replace
from pathlib import Path

_COMMENT = re.compile(r"\{.*?\}|\(\*.*?\*\)", re.S)
_FIRST = re.compile(r"\s*([A-Za-z_]\w*)")
_UNIT = re.compile(r"^\s*unit\s+[A-Za-z_]\w*\s*;", re.I | re.M)


def is_program(text: str) -> bool:
    code = _COMMENT.sub(" ", text)
    m = _FIRST.match(code)
    if m and m[1].lower() == "program":
        return True
    if m and m[1].lower() == "unit":
        return False
    return not _UNIT.search(code)


def programs(install: Path) -> list[str]:
    """Sorted upper-case stems of the install's program sources."""
    return sorted(p.stem.upper() for p in install.iterdir()
                  if p.is_file() and p.suffix.upper() == ".PAS"
                  and is_program(p.read_bytes().decode("latin-1")))


def staged_sources(install: Path) -> list[Path]:
    """The install's .PAS files minus those whose stem is also a shipped .TPU."""
    tpus = {p.stem.upper() for p in install.iterdir() if p.suffix.upper() == ".TPU"}
    return sorted(p for p in install.iterdir()
                  if p.is_file() and p.suffix.upper() == ".PAS" and p.stem.upper() not in tpus)


def library_units(names_csvs: list[Path], own: set[str]) -> list[str]:
    """Every unit spelling in the library names CSVs, minus our own (probe programs and probe
    units, compared upper-case). Spellings are kept as they are: FID names are `Unit.Name`
    and compare case-sensitively, so 6.0's COLORSEL and 7.x's ColorSel are both listed."""
    from .names import read_names
    out = set()
    for p in names_csvs:
        out |= {r.unit for r in read_names(p) if r.unit.upper() not in own}
    return sorted(out)


INIT = "@init"
ALIAS = "tpmap-alias"   # names.SOURCES; validate.ALIAS


def tpmap_truth(rows: list) -> tuple[list, list[str]]:
    """Held-out truth from a TPMAP (TP 4.0) map's name rows: (kept rows, one line per dropped
    row). TPMAP's map gives a unit with no initialization code an `@` public anyway, at
    another public's address (EMS: Dos's `@` on Intr; GRDEMO: the zero-length DOS segment's
    `@` on Crt's own `@`, both assigned to Crt), which the other versions' maps do not do.
    Two rules, in order, and nothing else:
      1. an exact duplicate row (address, name, unit and source) is kept once;
      2. an `@init` row at an address another row names with another name is dropped.
    What remains at one address with two or more names of one unit is a genuine alias
    (GR3DEMO: Graph3's HiResColor and GraphBackground are one routine): every row there is
    kept with source `tpmap-alias` (from `tpmap`), and validate counts either name as
    correct. Anything else at one address (two units) is left alone, and validate refuses it.
    fidimport keeps the first name of such an address in the library, so these
    rows were never library names; no duplicate address had a match (recall only).
    Applied to TPMAP maps only (a held-out program compiled with TPMAP.LOG beside its map):
    the 5.0-7.x truths do not pass through here."""
    seen: set = set()
    once = []
    dropped = []
    for r in rows:
        key = (r.address, r.name, r.unit, r.source)
        if key in seen:
            dropped.append(f"{r.address} {r.unit}.{r.name}: exact duplicate")
            continue
        seen.add(key)
        once.append(r)
    names_at: dict[str, set] = {}
    for r in once:
        names_at.setdefault(r.address, set()).add(r.name)
    kept = []
    for r in once:
        if r.name == INIT and names_at[r.address] - {INIT}:
            others = ", ".join(sorted(names_at[r.address] - {INIT}))
            dropped.append(f"{r.address} {r.unit}.{r.name}: TPMAP placeholder on {others}")
            continue
        kept.append(r)
    at: dict[str, list] = {}
    for r in kept:
        at.setdefault(r.address, []).append(r)
    out = []
    for r in kept:
        group = at[r.address]
        if (len(group) > 1 and len({g.unit for g in group}) == 1
                and all(g.source == "tpmap" and g.name != INIT for g in group)):
            r = replace(r, source=ALIAS)
        out.append(r)
    return out, dropped
