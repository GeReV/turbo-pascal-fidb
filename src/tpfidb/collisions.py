"""collisions: keep a name out of the FidDb when its code means something else in another version.

Why it exists: FID cannot tell two functions apart that share a
full hash (the instruction skeleton, constants ignored). Across versions that produced wrong
names: TV 1.0's FreeBufMem / GetBufMem are TV 2.0's DisposeCache / NewCache; 6.0's DoneMemory
is an unnamed private routine of 7.x Memory; the units' @init blocks share one skeleton. So
a named function of library L enters the database only if every
OTHER library that has its full hash has it under the same name.

Rule (`exclusions`): for a function named N (source IMPORTED) with full hash H in library L,
if some other library M has functions with hash H but N is NOT among their names (they carry
other names, or none: an unnamed function placed in that probe, source not IMPORTED), then
(L, N, H) is excluded. Siblings that share one skeleton under the same names in both
versions (Graph.GetMaxX/GetMaxY) are kept by this rule: FID separates them by parent/child
relations, and excluding them was measured to have removed no wrong row while costing correct
ones. (Rule 5 excludes that group anyway, because 4.0 holds its hash on GetGraphMode, which
rule 1 excludes.)
Only that hash is excluded; other bodies of N in L (another hash) stay. Collisions inside
one library are not rule 1 (between named functions FID's own duplicate handling covers
them; an unnamed twin is rule 3). Functions without
a hash (under 4 code units) take no part. Names compare case-insensitively (Pascal
identifiers: 6.0 spells COLORSEL.REGISTERCOLORSEL where 7.0 has ColorSel.RegisterColorSel).

Rule 2 (`init_blocks=True`): every unit initialization block (`Unit.@init`) is excluded.
A precaution with NO measured case, kept on purpose. It was added for a 6.0
"Dos.@init matched as Crt.@init" row that turned out to be a truth bug (tpmap gave the code
to a zero-length DOS segment; it is Crt's @init, and FID was right). Unit init blocks are
short, constant-driven sequences whose skeletons may coincide across units; the rule gives
up all their matches for that (measured: about 18 / 10 / 10 correct rows in 6.0 / 7.0 / 7.01).

Rule 3 (`unnamed_twins=True`): a name N with full hash H in library L is excluded when some
probe of the SAME library L also holds H on an unnamed function (one that ExportFidHashes
lists, i.e. a function start, whose source is not IMPORTED). The measured case: 7.x
System.InOutProc (14 bytes) has the full hash of the unnamed FlushProc 14 bytes after it in
every 7.x probe; on a target FID could put InOutProc's name on FlushProc. Named siblings
with one hash inside a library are not touched (they have names; FID's own duplicate
handling and parent/child relations separate them). Rule 3 is independent of rules 1 and 2;
an exclusion lists every rule that hit it (`rules`).

Rule 4 (`named_twins=True`): within one library, when two or more NAMED functions share a full
hash under different names, every one of them is excluded (by that hash). The measured case:
the four 7-code-unit stubs System.RealAddP/SubP/MulP/DivP share one hash in every
library, and FID matched BGIDEMO's RealSubP as RealDivP. Excluding one name of a group would
leave the others free to land on its code, so the whole group goes.
`twin_names` restricts the rule: when given ({library: set of UPPER names}), a group is
excluded only if EVERY one of its names is in that library's set, so a name from another
source is never excluded by this rule. scripts/build passes the names a probe took from
reviewed RTL-source rows (NAMES.csv source `rtlsrc`) or reviewed FID hash-twin rows (source
`fidtwin`, 4.0: placed like rtlsrc rows, so a group with a fidtwin name is treated the
same; no such group exists in the shipped inputs), because the
general rule measured a cost: it would also drop the Graph/Turbo3/Drivers sibling groups
(GetMaxX/GetMaxY, Ellipse/Sector, ...) and with them 15 / 30 / 30 / 9 / 9 rows that were
scored correct (5.5 / 6.0 x2 / 7.0 / 7.01); FID separates those by parent/child relations
(rule 5 now excludes the GetMaxX/GetMaxY and Ellipse/Sector groups).
A mixed group stays: 7.x FlushProc (rtlsrc) and InOutProc (rtl) share a hash; excluding both
(an "any name listed" reading, measured) cost 60 correct rows per 7.x version (WriteEnd 20
scored, FlushProc 20 and InOutProc 20 small) and removed no wrong row.

Rule 5, the rule 1 group (`rule1_groups=True`): when rule 1 excludes a name by its full hash
H, every other NAMED function holding H, in any library, is excluded too (by that hash), so
the whole identical-code group goes. Why (measured when 4.0 was added): rule 1
compares the names each library holds for H BEFORE any exclusion and is applied once, not
to a fixpoint. 4.0 holds the Graph Ellipse/Sector hash on Graph.Ellipse and on an unnamed
function, so rule 1 excluded Sector in 5.0-7.01 (4.0 has no Sector on that code) but kept
5.0-7.01's Ellipse (Ellipse is among 4.0's names); rule 3 then dropped 4.0's own Ellipse.
The surviving Ellipse records landed on Sector's code (a wrong row per version), and with
no Sector record FID resolved the Arc/PieSlice pair, which shares another hash and was
separated only by their Ellipse/Sector child relations, to Arc at PieSlice's code. The
second measured group is 4.0 GetGraphMode, whose hash is GetMaxX/GetMaxY/GetX/GetY in every
version. Only rule 1 starts a group (a group started by rules 2-4 was not priced). A group
exclusion lists rule 5 and its colliding names.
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
GROUP = "(identical code of a rule 1 exclusion: {})"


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
    rules: tuple[int, ...] = ()      # the rules (1, 2, 3, 4, 5) that exclude it


def read_hashes(path, program: str) -> list[HashRow]:
    """ExportFidHashes.java output for one program."""
    with open(path, newline="") as f:
        r = csv.reader(f)
        if next(r, None) != HASH_HEADER:
            raise ValueError(f"{path}: header is not {','.join(HASH_HEADER)}")
        return [HashRow(program, a, n, s, h) for a, n, s, _cu, h in r]


def exclusions(libs: dict[str, list[HashRow]], init_blocks: bool = False,
               unnamed_twins: bool = False, named_twins: bool = False,
               twin_names: dict[str, set[str]] | None = None,
               rule1_groups: bool = False) -> list[Exclusion]:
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
    if rule1_groups:
        started = {h: sorted({n for (_l, n, hh), (_o, _p, rs) in found.items()
                              if hh == h and 1 in rs}, key=str.upper)
                   for (_l, _n, h), (_o, _p, rs) in found.items() if 1 in rs}
        for lib in sorted(libs):
            for r in libs[lib]:
                if r.source != NAMED or r.full_hash not in started:
                    continue
                if 1 in found.get((lib, r.name, r.full_hash), ((), (), ()))[2]:
                    continue    # a rule 1 exclusion itself: it started the group
                o, progs, rs = found.setdefault((lib, r.name, r.full_hash), (set(), set(), set()))
                o.add(GROUP.format(", ".join(started[r.full_hash])))
                progs.add(r.program)
                rs.add(5)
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


def source_names(paths: list, source: str | set[str]) -> set[str]:
    """UPPER `Unit.name` that the NAMES.csv files at `paths` (the probes of ONE library) take
    from `source` (one source, or a set of sources taken together). A name that one probe
    takes from `source` and another probe from a different source is an error (ValueError):
    rule 4's restriction would depend on which probe was read."""
    wanted = {source} if isinstance(source, str) else set(source)
    label = "/".join(sorted(wanted))
    got: dict[str, set[str]] = {}
    for path in paths:
        with open(path, newline="") as f:
            r = csv.DictReader(f)
            if r.fieldnames is None or not {"name", "unit", "source"} <= set(r.fieldnames):
                raise ValueError(f"{path}: not a NAMES.csv (needs name, unit, source columns)")
            for x in r:
                got.setdefault(f"{x['unit']}.{x['name']}".upper(), set()).add(x["source"])
    mixed = sorted(n for n, s in got.items() if s & wanted and s - wanted)
    if mixed:
        raise ValueError(f"names from {label} in one probe and another source in another: "
                         + ", ".join(f"{n} ({'/'.join(sorted(got[n]))})" for n in mixed))
    return {n for n, s in got.items() if s & wanted}


def library_dirs(pairs: list[tuple[str, Path]]) -> dict[str, list[HashRow]]:
    """(library, path) pairs, a path being one program's hash CSV (its stem names the program);
    several pairs may name one library."""
    out: dict[str, list[HashRow]] = {}
    for lib, p in pairs:
        out.setdefault(lib, []).extend(read_hashes(p, Path(p).stem))
    return out
