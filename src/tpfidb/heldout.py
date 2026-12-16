"""heldout: pick the held-out programs from a TP install's shipped demo sources.

Why it exists: the accuracy measure scores the database on Borland's own demo PROGRAMS
(never the probes, never our code, never a real target). A source is a program when its first
token, comments skipped, is `program`, or when it has no `unit NAME;` heading at all (a
headerless main program). Units, and sources that are neither, are not.

`tpmap_truth` is the TP 4.0 held-out truth rule for TPMAP maps (see there); `read_aliases`
reads its reviewed alias list, data/inputs/tpmap-aliases.csv.

`staged_sources` lists the install's .PAS files a held-out build may see: every one except
a unit shipped as a .TPU too (e.g. 6.0's APP.PAS beside APP.TPU), so `TPC /B` links
Borland's shipped TPU, as a user's program would, instead of rebuilding it from source.
"""
import csv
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
ALIAS = "tpmap-alias"   # names.TRUTH_SOURCES; validate.ALIAS
ALIAS_HEADER = ["program", "address", "names", "reason"]


def read_aliases(path) -> dict[str, dict[str, frozenset[str]]]:
    """program (upper case) -> address -> the `Unit.Name`s of one reviewed alias, from a
    `program,address,names,reason` CSV (`names` joined by `;`). Raises on a bad header, a row
    without exactly four fields, fewer than two distinct names, names of two units, an empty
    reason, or an address listed twice for one program."""
    with open(path, newline="") as f:
        r = csv.reader(f)
        if next(r, None) != ALIAS_HEADER:
            raise ValueError(f"{path}: header is not {','.join(ALIAS_HEADER)}")
        out: dict[str, dict[str, frozenset[str]]] = {}
        for n, row in enumerate(r, 2):
            if len(row) != len(ALIAS_HEADER):
                raise ValueError(f"{path}:{n}: expected {len(ALIAS_HEADER)} fields, "
                                 f"got {len(row)}")
            program, address, cell, reason = row
            names = [x for x in cell.split(";") if x]
            if len(set(names)) < 2 or len(set(names)) != len(names):
                raise ValueError(f"{path}:{n}: an alias needs two or more distinct names")
            if len({x.rpartition(".")[0] for x in names}) != 1 or "." not in names[0]:
                raise ValueError(f"{path}:{n}: names must be Unit.Name of one unit")
            if not reason.strip():
                raise ValueError(f"{path}:{n}: an alias needs a reason")
            at = out.setdefault(program.upper(), {})
            if address in at:
                raise ValueError(f"{path}:{n}: {program} {address} listed twice")
            at[address] = frozenset(names)
        return out


def tpmap_truth(rows: list, aliases: dict[str, frozenset[str]]) -> tuple[list, list[str]]:
    """Held-out truth from a TPMAP (TP 4.0) map's name rows: (kept rows, one line per dropped
    row). TPMAP's map gives a unit with no initialization code an `@` public anyway, at
    another public's address (EMS: Dos's `@` on Intr; GRDEMO: the zero-length DOS segment's
    `@` on Crt's own `@`, both assigned to Crt), which the other versions' maps do not do.
    Two rules, in order, and nothing else:
      1. an exact duplicate row (address, name, unit and source) is kept once;
      2. an `@init` row at an address another row names with another name is dropped.
    What remains at one address as two or more rows of one unit must be a reviewed alias:
    `aliases` (this program's entry of `read_aliases`) lists the address with exactly those
    `Unit.Name`s (GR3DEMO: Graph3's HiResColor and GraphBackground are one routine). Every
    row there is then kept with source `tpmap-alias` (from `tpmap`), and validate counts
    either name as correct. An unlisted such address, a listed one whose names differ, and
    a listed address with no such rows all raise ValueError. Rows of two units at one
    address are left alone, and validate refuses them.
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
    marked = set()
    for address, group in at.items():
        if len(group) < 2 or len({g.unit for g in group}) != 1:
            continue
        found = [f"{g.unit}.{g.name}" for g in group]
        listed = aliases.get(address)
        if listed is None:
            raise ValueError(f"{address}: {', '.join(found)} share one address, and the "
                             f"reviewed alias list has no alias there")
        if (len(set(found)) != len(found) or set(found) != listed
                or any(g.source != "tpmap" for g in group)):
            rows_text = ", ".join(f"{x} ({g.source})" for x, g in zip(found, group))
            raise ValueError(f"{address}: rows {rows_text} are not the listed alias "
                             f"{', '.join(sorted(listed))}")
        marked.add(address)
    stale = sorted(set(aliases) - marked)
    if stale:
        raise ValueError(f"listed aliases not found in the rows: {', '.join(stale)}")
    return [replace(r, source=ALIAS) if r.address in marked else r for r in kept], dropped
