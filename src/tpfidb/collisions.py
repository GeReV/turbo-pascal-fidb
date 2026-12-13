"""collisions: keep a name out of the FidDb when its code means something else in another version.

Why it exists (round 1; its report is not shipped): FID cannot tell two functions apart that share a
full hash (the instruction skeleton, constants ignored). Across versions that produced wrong
names: TV 1.0's FreeBufMem / GetBufMem are TV 2.0's DisposeCache / NewCache; 6.0's DoneMemory
is an unnamed private routine of 7.x Memory; the units' @init blocks share one skeleton. So,
per spec §11 (tuning), a named function of library L enters the database only if every
OTHER library that has its full hash has it under the same name.

Rule (`exclusions`): for a function named N (source IMPORTED) with full hash H in library L,
if some other library M has functions with hash H but N is NOT among their names (they carry
other names, or none: an unnamed function placed in that probe, source not IMPORTED), then
(L, N, H) is excluded. Siblings that share one skeleton under the same names in both
versions (Graph.GetMaxX/GetMaxY) are kept: FID separates them by parent/child relations, and
round 1 measured that excluding them removed no wrong row and cost correct ones.
Only that hash is excluded; other bodies of N in L (another hash) stay. Collisions inside
one library are not rule 1 (between named functions FID's own duplicate handling covers
them; an unnamed twin is rule 3). Functions without
a hash (under 4 code units) take no part. Names compare case-insensitively (Pascal
identifiers: 6.0 spells COLORSEL.REGISTERCOLORSEL where 7.0 has ColorSel.RegisterColorSel).

Rule 2 (`init_blocks=True`): every unit initialization block (`Unit.@init`) is excluded.
A precaution with NO measured case (controller ruling: kept). It was added for a 6.0
"Dos.@init matched as Crt.@init" row that turned out to be a truth bug (tpmap gave the code
to a zero-length DOS segment; it is Crt's @init, and FID was right). Unit init blocks are
short, constant-driven sequences whose skeletons may coincide across units; the rule gives
up all their matches for that. Measured cost: see the round-1 report (not shipped).

Rule 3 (`unnamed_twins=True`): a name N with full hash H in library L is excluded when some
probe of the SAME library L also holds H on an unnamed function (one that ExportFidHashes
lists, i.e. a function start, whose source is not IMPORTED). The measured case: 7.x
System.InOutProc (14 bytes) has the full hash of the unnamed FlushProc 14 bytes after it in
every 7.x probe; on a target FID could put InOutProc's name on FlushProc. Named siblings
with one hash inside a library are not touched (they have names; FID's own duplicate
handling and parent/child relations separate them). Rule 3 is independent of rules 1 and 2;
an exclusion lists every rule that hit it (`rules`).

Rule 4 (`named_twins=True`): within one library, when two or more NAMED functions share a full
hash under different names, every one of them is excluded (by that hash). The measured case
(round 3): the four 7-code-unit stubs System.RealAddP/SubP/MulP/DivP share one hash in every
library, and FID matched BGIDEMO's RealSubP as RealDivP. Excluding one name of a group would
leave the others free to land on its code, so the whole group goes.
`twin_names` restricts the rule: when given ({library: set of UPPER names}), a group is
excluded only if EVERY one of its names is in that library's set, so a name from another
source is never excluded by this rule. round1-build passes the names a probe took from
reviewed RTL-source rows (NAMES.csv source `rtlsrc`), because the
general rule measured a cost: it would also drop the Graph/Turbo3/Drivers sibling groups
(GetMaxX/GetMaxY, Ellipse/Sector, ...) and with them 15 / 30 / 30 / 9 / 9 rows that round 2
scored correct (5.5 / 6.0 x2 / 7.0 / 7.01); FID separates those by parent/child relations.
A mixed group stays: 7.x FlushProc (rtlsrc) and InOutProc (rtl) share a hash; excluding both
(an "any name listed" reading, measured) cost 60 correct rows per 7.x version (WriteEnd 20
scored, FlushProc 20 and InOutProc 20 small) and removed no wrong row.
"""
import csv
from dataclasses import dataclass
from pathlib import Path

HASH_HEADER = ["address", "name", "source", "code_units", "full_hash"]
NAMED = "IMPORTED"
UNNAMED = "(unnamed)"
INIT = "(unit initialization block)"
TWIN = "(unnamed twin in the same library)"
NAMED_TWIN = "(differently named twin in the same library: {})"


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
    rules: tuple[int, ...] = ()      # the rules (1, 2, 3, 4) that exclude it


def read_hashes(path, program: str) -> list[HashRow]:
    """ExportFidHashes.java output for one program."""
    with open(path, newline="") as f:
        r = csv.reader(f)
        if next(r, None) != HASH_HEADER:
            raise ValueError(f"{path}: header is not {','.join(HASH_HEADER)}")
        return [HashRow(program, a, n, s, h) for a, n, s, _cu, h in r]


def exclusions(libs: dict[str, list[HashRow]], init_blocks: bool = False,
               unnamed_twins: bool = False, named_twins: bool = False,
               twin_names: dict[str, set[str]] | None = None) -> list[Exclusion]:
    by_hash: dict[str, dict[str, dict[str, str]]] = {}  # hash -> library -> UPPER -> spelling
    for lib, rows in libs.items():
        for r in rows:
            if r.full_hash:
                key = r.name.upper() if r.source == NAMED else ""
                by_hash.setdefault(r.full_hash, {}).setdefault(lib, {}).setdefault(key, r.name)
    found: dict[tuple[str, str, str], tuple[set[str], set[str], set[int]]] = {}
    for lib in sorted(libs):
        for r in libs[lib]:
            if not r.full_hash or r.source != NAMED:
                continue
            others: set[str] = set()
            rules: set[int] = set()
            if init_blocks and r.name.endswith(".@init"):
                others.add(INIT)
                rules.add(2)
            else:
                for m, names in by_hash[r.full_hash].items():
                    if m == lib or r.name.upper() in names:
                        continue
                    others |= {f"{m}: {n if k else UNNAMED}" for k, n in names.items()}
                    rules.add(1)
            if unnamed_twins and "" in by_hash[r.full_hash][lib]:
                others.add(TWIN)
                rules.add(3)
            group = {k: n for k, n in by_hash[r.full_hash][lib].items() if k}
            if (named_twins and len(group) > 1
                    and (twin_names is None or group.keys() <= twin_names.get(lib, set()))):
                others.add(NAMED_TWIN.format(", ".join(sorted(
                    n for k, n in group.items() if k != r.name.upper()))))
                rules.add(4)
            if others:
                o, progs, rs = found.setdefault((lib, r.name, r.full_hash), (set(), set(), set()))
                o |= others
                progs.add(r.program)
                rs |= rules
    return [Exclusion(lib, name, h, tuple(sorted(o)), tuple(sorted(p)), tuple(sorted(rs)))
            for (lib, name, h), (o, p, rs) in sorted(found.items())]


def write_exclude(excl: list[Exclusion], path) -> None:
    """The BuildFidDb EXCLUDE file: library<TAB>name<TAB>full_hash per line."""
    with open(path, "w") as f:
        for e in excl:
            f.write(f"{e.library}\t{e.name}\t{e.full_hash}\n")


def write_report(excl: list[Exclusion], path) -> None:
    with open(path, "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["library", "name", "full_hash", "programs", "others", "rules"])
        for e in excl:
            w.writerow([e.library, e.name, e.full_hash, ";".join(e.programs), ";".join(e.others),
                        ";".join(map(str, e.rules))])


def source_names(paths: list, source: str) -> set[str]:
    """UPPER `Unit.name` that the NAMES.csv files at `paths` (the probes of ONE library) take
    from `source`. A name that one probe takes from `source` and another probe from a
    different source is an error (ValueError): rule 4's restriction would depend on which
    probe was read."""
    got: dict[str, set[str]] = {}
    for path in paths:
        with open(path, newline="") as f:
            r = csv.DictReader(f)
            if r.fieldnames is None or not {"name", "unit", "source"} <= set(r.fieldnames):
                raise ValueError(f"{path}: not a NAMES.csv (needs name, unit, source columns)")
            for x in r:
                got.setdefault(f"{x['unit']}.{x['name']}".upper(), set()).add(x["source"])
    mixed = sorted(n for n, s in got.items() if source in s and len(s) > 1)
    if mixed:
        raise ValueError(f"names from {source} in one probe and another source in another: "
                         + ", ".join(f"{n} ({'/'.join(sorted(got[n]))})" for n in mixed))
    return {n for n, s in got.items() if source in s}


def library_dirs(pairs: list[tuple[str, Path]]) -> dict[str, list[HashRow]]:
    """(library, path) pairs, a path being one program's hash CSV (its stem names the program);
    several pairs may name one library."""
    out: dict[str, list[HashRow]] = {}
    for lib, p in pairs:
        out.setdefault(lib, []).extend(read_hashes(p, Path(p).stem))
    return out
