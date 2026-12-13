"""heldout: pick the held-out programs from a TP install's shipped demo sources.

Why it exists: the accuracy measure scores the database on Borland's own demo PROGRAMS (never the probes,
never our code, never a real target). A source is a program when its first token, comments
skipped, is `program`, or when it has no `unit NAME;` heading at all (a headerless main
program). Units, and sources that are neither, are not.

`staged_sources` lists the install's .PAS files a held-out build may see: every one except
a unit shipped as a .TPU too (e.g. 6.0's APP.PAS beside APP.TPU), so `TPC /B` links
Borland's shipped TPU, as a user's program would, instead of rebuilding it from source.
"""
import re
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
