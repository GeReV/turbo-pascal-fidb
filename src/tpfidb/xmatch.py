"""xmatch: name one release's System entries from another's by identical code, at any index.

Why it exists: TP 5.5 has no source that names its System entries, and its entry table is not
6.0's position for position, so tpcarry's same-index rule does not apply. A reviewed 6.0
(10-23-1990) name is carried to a 5.5 entry only where the TPU code proves it is the same
routine: equal bytes outside fixups, equal fixup positions, equal relocation records once
normalised (below), every intra-System call or jump landing on an entry that is itself matched
to the corresponding 6.0 entry, and a unique name (spec Design §5). Precision is the point; an
entry that fails any clause stays unnamed, and a name is never invented.

CANONICAL RELOCATIONS (`canonical`), for entry k's extent (block b, lo, hi) (tiers.extents),
for each record with lo <= patch < hi, at p = patch - lo:
  0x00/0x10 (entry ref)  static ("E", type, p, target); ref (ref // entry_record_size, 0).
                         ValueError when ref is no multiple of the record size.
  0x50/0x60 (own block)  ValueError when ref != 8 * b. A target inside the extent is static
                         ("S", type, p, target - lo). Else the lowest-index entry c whose
                         extent in b holds it: ("X", type, p, target - lo_c), ref (c, 1). Else,
                         below the block's first entry offset f: ("O", type, p, target, R), R
                         = the block's bytes [0, f) with fixup bytes zeroed (so the pointed-at
                         content is compared). Else Unresolvable (the entry cannot be matched).
  any other type         ("R", type, p, ref, target): raw equality (0x90/0xA0/0xD0 undecoded).
  Two records at one p raise ValueError.
STATIC SIGNATURE: (extent bytes with fixup bytes zeroed, fixup positions, sorted static list);
refs are ordered by p. The MASKED signature is its first two parts only.

MATCH (`match`): new a and old b are candidates when both have an extent, equal static
signatures and >= tiers.MIN_EXACT_BYTES unmasked bytes, and the signature holds NO undecoded
("R") record. UNDECODED GATE (final review, round 2 step 2): raw equality of a record whose
meaning is unknown is not proof of the same object (the 5.5/6.0 0xD0 records shift by +6 only
from data offset 0x28; below it the variables differ), so such an entry is never carried; its
reason is R_UNDECODED and it goes to hand review (HAND CANDIDATES, clause `undecoded`). The candidate pairs are then pruned to
the GREATEST FIXED POINT: (a, b) is removed when the ref lists differ in length or kind, or an
aligned ref pair (a', b') is not itself a current pair. Order-independent; a cycle of calls
survives. An unmatched entry's reason is read from the final state (lowest old candidate,
first ref by p whose pair is gone), so it does not depend on removal order.

NAMING (`name`): a is carried only when every old b it matches is named and all share one
name. `named_old` is keyed by old index; aliases (indices at one named address) all count.

HAND CANDIDATES (`hand_candidates`, spec ruling B): an uncarried new entry with >=
MIN_EXACT_BYTES unmasked bytes whose MASKED signature equals that of at least one old entry,
where every such old entry is named and all share one name, and whose canonical static list
or call targets differ, or whose comparison holds an undecoded record (clause `undecoded`
when that is its only evidence; the raw-equal undecoded records are listed in `undecoded`,
the differing ones in the relocation diffs). Its evidence lists each differing static item by p with both raw
records and what each points at (`describe`), and each aligned callee pair that is not a final
pair. Diffs are taken against every old twin; twins with identical evidence collapse to one.

THUNK CLAUSE (`hand_candidates`, coordinator ruling, Task 5 fix round 1): an uncarried new
entry with FEWER than MIN_EXACT_BYTES unmasked bytes (so `match` never pairs it) is also a
candidate when, among the old entries with its masked signature, those with an equal static
signature and whose aligned refs are all final pairs single out exactly one old routine (one
extent; aliases at it count) that is named. The size gate is waived, never the rest: the
match is by code and by callees that the fixed point already matched. Its evidence is each
aligned call target (`call_targets`: new callee, old callee). Measured: 5.5 114/115, 4-byte
thunks to 142/143 that are masked twins of both 6.0 114 RCmp and 115 RFloat.

RTL-SOURCE NAMES (round 3, `rtlsrc_named`, `rtlsrc_conflicts`): the reviewed System rows of
the OLD release's inputs/rtl-names-<slug>.csv (srcnames.reviewed) whose full-link address is an
old entry's name that entry, exactly like a --names-old row (a row at a non-entry address, an
internal label, names nothing here); an entry both files name must get one name. A name carried
from such a row keeps source `carried`. The reviewed System rows of the NEW release's file must
agree with what is written: a written row on an address a new rtlsrc row names otherwise, or a
written name a new rtlsrc row places at another address, is an error (one address, one name;
one name, one routine), since tpnames would join the two files in one program.
"""
from dataclasses import dataclass, field

from .tiers import MIN_EXACT_BYTES, _span, extents
from .tpu import Reloc, SystemUnit, entry_record_size

ENTRY_TYPES = (0x00, 0x10)
BLOCK_TYPES = (0x50, 0x60)

R_NO_EXTENT = "no extent"
R_FEW = "< MIN_EXACT_BYTES unmasked"
R_UNRESOLVABLE = "unresolvable own-block target"
R_NO_TWIN = "no old entry with equal bytes, fixups and relocations"
R_UNDECODED = "undecoded relocation record (hand review)"

__all__ = ["canonical", "match", "name", "describe", "hand_candidates", "masked_twins",
           "rtlsrc_named", "rtlsrc_conflicts", "HandCandidate", "RelocDiff", "Unresolvable",
           "extents"]


class Unresolvable(Exception):
    """An own-block target at or past the block's first entry that no extent holds."""


@dataclass(frozen=True)
class RelocDiff:
    p: int
    new: Reloc | None
    old: Reloc | None
    new_points_at: str
    old_points_at: str


@dataclass(frozen=True)
class HandCandidate:
    index: int
    old: list[int]
    name: str
    reloc_diffs: list[RelocDiff]
    callee_diffs: list[tuple[int, int]]
    clause: str = "twin"  # "twin" (ruling B), "thunk" (below MIN_EXACT_BYTES) or "undecoded"
    call_targets: list[tuple[int, int]] = field(default_factory=list)  # thunk: (new, old)
    # undecoded ("R") records equal raw on both sides (differing ones are in reloc_diffs)
    undecoded: list[RelocDiff] = field(default_factory=list)


def _first_offsets(ext_all: dict) -> dict[int, int]:
    first: dict[int, int] = {}
    for b, lo, _ in ext_all.values():
        first[b] = min(first.get(b, lo), lo)
    return first


def _holder(ext_all: dict, b: int, target: int) -> int | None:
    """Lowest-index entry whose extent in block b holds target."""
    for c in sorted(ext_all):
        cb, lo, hi = ext_all[c]
        if cb == b and lo <= target < hi:
            return c
    return None


def _unmasked(unit: SystemUnit, ext: tuple[int, int, int]) -> int:
    code, mask = _span(unit, ext)
    return len(code) - len(mask)


def unmasked(unit: SystemUnit, k: int) -> int:
    """Unmasked bytes of entry k's extent (for reports)."""
    return _unmasked(unit, extents(unit)[k])


def _masked(unit: SystemUnit, ext: tuple[int, int, int]) -> tuple[bytes, tuple[int, ...]]:
    code, mask = _span(unit, ext)
    return bytes(0 if i in mask else x for i, x in enumerate(code)), tuple(sorted(mask))


def _items(unit: SystemUnit, ext_all: dict, k: int):
    """{p: (static item, ref or None, raw Reloc)} for entry k; an unresolvable own-block target
    gets the static item ("U", type, p, target) (canonical raises on it)."""
    b, lo, hi = ext_all[k]
    size = entry_record_size(unit.signature)
    blk = unit.blocks[b]
    out: dict[int, tuple[tuple, tuple[int, int] | None, Reloc]] = {}
    for r in blk.relocs:
        if not lo <= r.patch < hi:
            continue
        p = r.patch - lo
        if p in out:
            raise ValueError(f"entry {k}: two relocation records at extent offset {p:#x}")
        ref = None
        if r.type in ENTRY_TYPES:
            if r.ref % size:
                raise ValueError(f"entry {k}: type {r.type:#04x} ref {r.ref:#x} is not an "
                                 f"entry-table offset ({size}-byte records)")
            st: tuple = ("E", r.type, p, r.target)
            ref = (r.ref // size, 0)
        elif r.type in BLOCK_TYPES:
            if r.ref != 8 * b:
                raise ValueError(f"entry {k}: type {r.type:#04x} ref {r.ref:#x} is not its own "
                                 f"block {b} (expected {8 * b:#x})")
            if lo <= r.target < hi:
                st = ("S", r.type, p, r.target - lo)
            else:
                c = _holder(ext_all, b, r.target)
                f = _first_offsets(ext_all)[b]
                if c is not None:
                    st = ("X", r.type, p, r.target - ext_all[c][1])
                    ref = (c, 1)
                elif r.target < f:
                    fx = set(blk.fixups or ())
                    region = bytes(0 if i in fx else x for i, x in enumerate(blk.code[:f]))
                    st = ("O", r.type, p, r.target, region)
                else:
                    st = ("U", r.type, p, r.target)
        else:
            st = ("R", r.type, p, r.ref, r.target)
        out[p] = (st, ref, r)
    return out


def canonical(unit: SystemUnit, ext_all: dict, k: int) -> tuple[tuple, list[tuple[int, int]]]:
    """(static signature, refs ordered by p) of entry k (module doc). Raises Unresolvable for
    an own-block target no extent holds, ValueError for a malformed record."""
    items = _items(unit, ext_all, k)
    if any(st[0] == "U" for st, _, _ in items.values()):
        raise Unresolvable(f"entry {k}")
    masked, mask = _masked(unit, ext_all[k])
    static = tuple(sorted(st for st, _, _ in items.values()))
    refs = [items[p][1] for p in sorted(items) if items[p][1] is not None]
    return (masked, mask, static), refs


def _drop_reason(ra: list, rb: list, current: set, b: int) -> str:
    if len(ra) != len(rb) or any(x[1] != y[1] for x, y in zip(ra, rb)):
        return f"relocation refs differ in kind from old {b}"
    for (a2, _), (b2, _) in zip(ra, rb):  # b2: the old callee a2 must pair with
        if (a2, b2) not in current:
            return f"calls/jumps to {a2} not matched to the corresponding old entry"
    return f"dropped from old {b}"  # unreachable: a consistent pair stays in the fixed point


def match(unit_new: SystemUnit, unit_old: SystemUnit
          ) -> tuple[dict[int, frozenset[int]], dict[int, str]]:
    """(new index -> old indices it matches at the fixed point; new index -> reason it has
    none). Every new entry is in exactly one of the two."""
    xn, xo = extents(unit_new), extents(unit_old)
    index: dict[tuple, list[int]] = {}
    old_refs: dict[int, list] = {}
    for j in sorted(xo):
        # only skips work: equal signatures have equal unmasked counts, so the new-side
        # check below already enforces MIN_EXACT_BYTES (removing this changes no result)
        if _unmasked(unit_old, xo[j]) < MIN_EXACT_BYTES:
            continue
        try:
            sig, refs = canonical(unit_old, xo, j)
        except Unresolvable:
            continue
        index.setdefault(sig, []).append(j)
        old_refs[j] = refs
    reasons: dict[int, str] = {}
    new_refs: dict[int, list] = {}
    cand: dict[int, list[int]] = {}
    for a in sorted(e.index for e in unit_new.entries):
        if a not in xn:
            reasons[a] = R_NO_EXTENT
            continue
        if _unmasked(unit_new, xn[a]) < MIN_EXACT_BYTES:
            reasons[a] = R_FEW
            continue
        try:
            sig, refs = canonical(unit_new, xn, a)
        except Unresolvable:
            reasons[a] = R_UNRESOLVABLE
            continue
        if sig not in index:
            reasons[a] = R_NO_TWIN
            continue
        if any(st[0] == "R" for st in sig[2]):
            reasons[a] = R_UNDECODED
            continue
        cand[a] = index[sig]
        new_refs[a] = refs

    def consistent(a: int, b: int) -> bool:
        ra, rb = new_refs[a], old_refs[b]
        return (len(ra) == len(rb) and all(x[1] == y[1] for x, y in zip(ra, rb))
                and all((x[0], y[0]) in current for x, y in zip(ra, rb)))

    current = {(a, b) for a, bs in cand.items() for b in bs}
    changed = True
    while changed:
        changed = False
        for pair in sorted(current):
            if not consistent(*pair):
                current.discard(pair)
                changed = True
    pairs: dict[int, frozenset[int]] = {}
    for a in sorted(cand):
        bs = frozenset(b for b in cand[a] if (a, b) in current)
        if bs:
            pairs[a] = bs
        else:
            b = min(cand[a])
            reasons[a] = _drop_reason(new_refs[a], old_refs[b], current, b)
    return pairs, reasons


def name(pairs: dict[int, frozenset[int]], named_old: dict[int, str]
         ) -> tuple[dict[int, str], dict[int, str]]:
    """(new index -> carried name; new index -> reason not named), over the matched entries."""
    carried: dict[int, str] = {}
    why: dict[int, str] = {}
    for a in sorted(pairs):
        bs = sorted(pairs[a])
        unnamed = [b for b in bs if b not in named_old]
        names = sorted({named_old[b] for b in bs if b in named_old})
        if unnamed and not names:
            why[a] = "matches only unnamed old " + ", ".join(map(str, unnamed))
        elif unnamed:
            why[a] = "also matches unnamed old " + ", ".join(map(str, unnamed))
        elif len(names) > 1:
            why[a] = "ambiguous: " + ", ".join(names)
        else:
            carried[a] = names[0]
    return carried, why


def describe(unit: SystemUnit, block: int, reloc: Reloc) -> str:
    """What a record points at, as far as it can be resolved (module doc, RelocDiff)."""
    t = reloc.type
    if t in ENTRY_TYPES:
        size = entry_record_size(unit.signature)
        if reloc.ref % size == 0:
            return f"entry {reloc.ref // size}"
        return f"ref {reloc.ref:#x} (not an entry-table offset)"
    elif t in BLOCK_TYPES:
        s = f"block {block} +{reloc.target:#x}"
        if reloc.ref != 8 * block:
            return s + f" (ref {reloc.ref:#x} is not this block)"
        ext_all = extents(unit)
        c = _holder(ext_all, block, reloc.target)
        if c is not None:
            return s + f" (entry {c} +{reloc.target - ext_all[c][1]:#x})"
        first = _first_offsets(ext_all).get(block)
        if first is not None and reloc.target < first:
            return s + " (pre-entry region)"
        return s + " (no entry's extent holds it)"
    elif t == 0xD0:
        return f"data offset {reloc.target:#x} (undecoded type 0xD0)"
    return f"ref {reloc.ref:#x} target {reloc.target:#x} (undecoded type 0x{t:02X})"


def masked_twins(unit_new: SystemUnit, unit_old: SystemUnit, carried: set[int]
                 ) -> dict[int, list[int]]:
    """Old index -> the uncarried new entries whose MASKED signature (extent bytes with fixup
    bytes zeroed, fixup positions) equals its own. Old entries with no such twin are absent."""
    xn, xo = extents(unit_new), extents(unit_old)
    by_sig: dict[tuple, list[int]] = {}
    for a in sorted(xn):
        if a not in carried:
            by_sig.setdefault(_masked(unit_new, xn[a]), []).append(a)
    out: dict[int, list[int]] = {}
    for j in sorted(xo):
        twins = by_sig.get(_masked(unit_old, xo[j]))
        if twins:
            out[j] = list(twins)
    return out


def _evidence(unit_new, unit_old, xn, xo, a, j, final: set
              ) -> tuple[list[RelocDiff], list[tuple[int, int]], list[RelocDiff]]:
    na, oj = _items(unit_new, xn, a), _items(unit_old, xo, j)
    diffs = []
    undecoded = []
    for p in sorted(set(na) | set(oj)):
        sn = na[p][0] if p in na else None
        so = oj[p][0] if p in oj else None
        if sn == so:
            if sn[0] == "R":
                r = na[p][2]
                d = describe(unit_new, xn[a][0], r)
                undecoded.append(RelocDiff(p, r, oj[p][2], d,
                                           describe(unit_old, xo[j][0], oj[p][2])))
            continue
        rn = na[p][2] if p in na else None
        ro = oj[p][2] if p in oj else None
        diffs.append(RelocDiff(
            p, rn, ro,
            describe(unit_new, xn[a][0], rn) if rn else "(no record)",
            describe(unit_old, xo[j][0], ro) if ro else "(no record)"))
    callees = []
    for p in sorted(set(na) & set(oj)):
        rn, ro = na[p][1], oj[p][1]
        if rn is not None and ro is not None and rn[1] == ro[1] and (rn[0], ro[0]) not in final:
            callees.append((rn[0], ro[0]))
    return diffs, callees, undecoded


def _singled_out(unit_new, unit_old, xn, xo, a, olds, final) -> list[int]:
    """THUNK CLAUSE: the old twins j of a with an equal static signature whose aligned refs
    are all final pairs; [] when a or j is unresolvable or refs disagree."""
    try:
        sig_a, refs_a = canonical(unit_new, xn, a)
    except Unresolvable:
        return []
    out = []
    for j in olds:
        try:
            sig_j, refs_j = canonical(unit_old, xo, j)
        except Unresolvable:
            continue
        if (sig_j == sig_a and len(refs_j) == len(refs_a)
                and all(x[1] == y[1] and (x[0], y[0]) in final
                        for x, y in zip(refs_a, refs_j))):
            out.append(j)
    return out


def _aligned_targets(unit_new, unit_old, xn, xo, a, j) -> list[tuple[int, int]]:
    _, ra = canonical(unit_new, xn, a)
    _, rj = canonical(unit_old, xo, j)
    return [(x[0], y[0]) for x, y in zip(ra, rj)]


def hand_candidates(unit_new: SystemUnit, unit_old: SystemUnit,
                    pairs: dict[int, frozenset[int]], named_old: dict[int, str]
                    ) -> dict[int, HandCandidate]:
    """Spec ruling B (module doc). Evidence is taken against each old twin; when the twins
    disagree, the differing evidence of every twin is kept (each diff once)."""
    carried, _ = name(pairs, named_old)
    final = {(a, b) for a, bs in pairs.items() for b in bs}
    xn, xo = extents(unit_new), extents(unit_old)
    old_by_masked: dict[tuple, list[int]] = {}
    for j in sorted(xo):
        old_by_masked.setdefault(_masked(unit_old, xo[j]), []).append(j)
    out: dict[int, HandCandidate] = {}
    for a in sorted(xn):
        if a in carried:
            continue
        olds = old_by_masked.get(_masked(unit_new, xn[a]))
        if not olds:
            continue
        if _unmasked(unit_new, xn[a]) < MIN_EXACT_BYTES:
            single = _singled_out(unit_new, unit_old, xn, xo, a, olds, final)
            if (single and len({xo[j] for j in single}) == 1
                    and all(j in named_old for j in single)):
                out[a] = HandCandidate(a, single, named_old[single[0]], [], [], "thunk",
                                       _aligned_targets(unit_new, unit_old, xn, xo, a,
                                                        single[0]))
            continue
        if any(j not in named_old for j in olds):
            continue
        names = {named_old[j] for j in olds}
        if len(names) != 1:
            continue
        diffs: list[RelocDiff] = []
        callees: list[tuple[int, int]] = []
        undecoded: list[RelocDiff] = []
        for j in olds:
            d, c, u = _evidence(unit_new, unit_old, xn, xo, a, j, final)
            diffs += [x for x in d if x not in diffs]
            callees += [x for x in c if x not in callees]
            undecoded += [x for x in u if x not in undecoded]
        if diffs or callees:
            out[a] = HandCandidate(a, list(olds), names.pop(), diffs, callees,
                                   undecoded=undecoded)
        elif undecoded:
            out[a] = HandCandidate(a, list(olds), names.pop(), [], [], "undecoded",
                                   undecoded=undecoded)
    return out


def _system_rows(rows, unit: SystemUnit, what: str) -> list:
    """The System rows of reviewed srcnames rows, each checked to be for this unit (unit_len =
    the TPU's System code size, hex, as tpnames checks it)."""
    size = sum(b.size for b in unit.blocks)
    out = []
    for s in rows:
        if s.unit != "System":
            continue
        if int(s.unit_len, 16) != size:
            raise ValueError(f"{what}: row System.{s.name}: unit_len {s.unit_len} is not this "
                             f"TPU's System code size {size:04x}")
        out.append(s)
    return out


def rtlsrc_named(rows, unit: SystemUnit, full_link: dict[int, str],
                 named: dict[int, str], what: str = "rtlsrc") -> dict[int, str]:
    """RTL-SOURCE NAMES (module doc), old side: `named` (old index -> name, from --names-old)
    plus every index whose full-link address a reviewed System row of `rows` names. `rows` are
    srcnames.reviewed rows. ValueError when a row is for another unit or names an entry that
    `named` names otherwise."""
    by_addr = {s.address: s.name for s in _system_rows(rows, unit, what)}
    out = dict(named)
    for k, ad in sorted(full_link.items()):
        n = by_addr.get(ad)
        if n is None:
            continue
        if k in out and out[k] != n:
            raise ValueError(f"{what}: row {ad} {n}: old entry {k} is already named "
                             f"{out[k]!r}")
        out[k] = n
    return out


def rtlsrc_conflicts(written, rows, unit: SystemUnit, what: str = "rtlsrc") -> list[str]:
    """RTL-SOURCE NAMES (module doc), new side: one message per written names row (address,
    name) that a reviewed System row of `rows` contradicts (same address, other name; or same
    name, other address). [] when they agree. ValueError when a row is for another unit."""
    src = _system_rows(rows, unit, what)
    by_addr = {s.address: s.name for s in src}
    by_name = {s.name: s.address for s in src}
    bad = []
    for r in written:
        n = by_addr.get(r.address)
        if n is not None and n != r.name:
            bad.append(f"written row {r.address} {r.name} ({r.source}): {what} names "
                       f"{r.address} {n}")
        a = by_name.get(r.name)
        if a is not None and a != r.address:
            bad.append(f"written row {r.address} {r.name} ({r.source}): {what} places "
                       f"{r.name} at {a}")
    return bad
