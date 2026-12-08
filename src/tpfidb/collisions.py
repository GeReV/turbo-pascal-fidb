"""collisions: keep a name out of the FidDb when its code means something else in another version.

Why it exists (round 1, reports/round1.md): FID cannot tell two functions apart that share a
full hash (the instruction skeleton, constants ignored). Across versions that produced wrong
names: TV 1.0's FreeBufMem / GetBufMem are TV 2.0's DisposeCache / NewCache; 6.0's DoneMemory
is an unnamed private routine of 7.x Memory; the units' @init blocks share one skeleton. So,
per spec §11 (tuning), a named function of library L enters the database only if, in every
OTHER library, each function with the same full hash carries the same name.

Rule (`exclusions`): for a function named N (source IMPORTED) with full hash H in library L,
if some other library M has a function with hash H whose name is not N, or that has no name
(an unnamed function placed in that probe: source not IMPORTED), then (L, N, H) is excluded.
Only that hash is excluded; other bodies of N in L (another hash) stay. Collisions inside
one library are not this rule (FID's own duplicate handling covers those). Functions without
a hash (under 4 code units) take no part.
"""
import csv
from dataclasses import dataclass
from pathlib import Path

HASH_HEADER = ["address", "name", "source", "code_units", "full_hash"]
NAMED = "IMPORTED"
UNNAMED = "(unnamed)"


@dataclass(frozen=True)
class HashRow:
    program: str
    address: str
    name: str
    source: str
    full_hash: str   # "" when FID gives no hash


@dataclass(frozen=True)
class Exclusion:
    library: str
    name: str
    full_hash: str
    others: tuple[str, ...]          # "<other library>: <name or (unnamed)>", sorted
    programs: tuple[str, ...] = ()   # programs of `library` where the name has this hash


def read_hashes(path, program: str) -> list[HashRow]:
    """ExportFidHashes.java output for one program."""
    with open(path, newline="") as f:
        r = csv.reader(f)
        if next(r, None) != HASH_HEADER:
            raise ValueError(f"{path}: header is not {','.join(HASH_HEADER)}")
        return [HashRow(program, a, n, s, h) for a, n, s, _cu, h in r]


def exclusions(libs: dict[str, list[HashRow]]) -> list[Exclusion]:
    by_hash: dict[str, dict[str, set[str]]] = {}   # hash -> library -> names ("" unnamed)
    for lib, rows in libs.items():
        for r in rows:
            if r.full_hash:
                by_hash.setdefault(r.full_hash, {}).setdefault(lib, set()).add(
                    r.name if r.source == NAMED else "")
    found: dict[tuple[str, str, str], tuple[set[str], set[str]]] = {}
    for lib in sorted(libs):
        for r in libs[lib]:
            if not r.full_hash or r.source != NAMED:
                continue
            others = set()
            for m, names in by_hash[r.full_hash].items():
                if m == lib:
                    continue
                for n in names - {r.name}:
                    others.add(f"{m}: {n or UNNAMED}")
            if others:
                o, progs = found.setdefault((lib, r.name, r.full_hash), (set(), set()))
                o |= others
                progs.add(r.program)
    return [Exclusion(lib, name, h, tuple(sorted(o)), tuple(sorted(p)))
            for (lib, name, h), (o, p) in sorted(found.items())]


def write_exclude(excl: list[Exclusion], path) -> None:
    """The BuildFidDb EXCLUDE file: library<TAB>name<TAB>full_hash per line."""
    with open(path, "w") as f:
        for e in excl:
            f.write(f"{e.library}\t{e.name}\t{e.full_hash}\n")


def write_report(excl: list[Exclusion], path) -> None:
    with open(path, "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["library", "name", "full_hash", "programs", "others"])
        for e in excl:
            w.writerow([e.library, e.name, e.full_hash, ";".join(e.programs), ";".join(e.others)])


def library_dirs(pairs: list[tuple[str, Path]]) -> dict[str, list[HashRow]]:
    """(library, path) pairs, a path being one program's hash CSV (its stem names the program);
    several pairs may name one library."""
    out: dict[str, list[HashRow]] = {}
    for lib, p in pairs:
        out.setdefault(lib, []).extend(read_hashes(p, Path(p).stem))
    return out
