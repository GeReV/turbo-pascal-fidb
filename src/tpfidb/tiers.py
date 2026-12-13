"""tiers: name TP 6.0's System entries from 7.x's, by tier (spec §12).

Why it exists: neither 6.0 route names System. 7.x's System entries are named by SYSTEM.PAS
(route B, entry k = k-th MSDOS external), and the 6.0 TPU uses the same entry numbering for
the compiler-called routines (the TP6-vs-TP7 overlap study, not shipped: indices <= 137 agree on every
anchor), except where an index was reused (9 and 10). So a 6.0 entry may take the 7.x name
at its index, but only with evidence, and the kind of evidence is kept as the name's tier.

Tiers, in precedence order (`assign_tiers`):
  hand        a reviewed name from hand-names-60.csv (a derivation input, not shipped) (by 6.0 entry index); overrides.
              Only rows whose reviewer is `controller+review` are names; `pending` rows
              (written before the controller's independent review) are read and checked,
              but name nothing (`read_hand`).
  unnamed     index > len(externals): 7.x has no name at that index, so nothing below can
              name it. (Checked right after `hand`; the brief lists it last, but there it is
              unreachable for exact/same-code entries past 154.)
  exact       the entry's TPU code is byte-identical to the 7.x entry at the same index with
              fixup bytes masked (`exact_indices`, below).
  same-code   the Ghidra functions at the two entry addresses have an equal FID full hash
              (same instruction skeleton; operand values may differ), and that 6.0 hash
              matches exactly ONE 7.x index, the same index (7.x 103 and 104 share a hash:
              neither can be named from it). Same index only; a
              same-hash pair at different indices is reported (`cross_index_hash_pairs`),
              never named. CONFLICT: a 6.0 entry carries one hash per probe that hashed it
              (a union); if ANY of them is owned by exactly one 7.x index other than k, the
              entry is a conflict (`hash_conflicts`): not same-code, and no name from any
              tier below either (it is counted `unverified`; ruling after the Task 9 review).
  same-slot   index <= len(externals), call sites agree >= 1 and disagree == 0.
  reused      call sites disagree > 0. Never named.
  unverified  no call-site evidence, or a same-code conflict (above). Never named.

EXACT EXTENT: an entry's bytes are its block's code from the entry offset to the next
STRICTLY greater entry offset in the same block, or to the block end (entries aliasing one
offset share an extent; none is empty). Exact needs both versions to have the index, equal
extent length, at least MIN_EXACT_BYTES (4) compared unmasked bytes (fewer falls through to
the next tier), the same fixup byte positions within the extent (Block.fixups), and equal
bytes at every other position. This is TPU bytes, independent of Ghidra, so it can differ
from Ghidra's function body (which may stop early, or run on past the next entry).

CALL-SITE ALIGNMENT (`align_calls`): both versions compiled the same probe source, so the
program's procedures (Ghidra functions in the probe's own code segments, address order) are
paired one to one; a different procedure count raises AlignError. Ghidra does not always cut
both builds into the same functions (a procedure split in two, VMT-only methods found in one
build only), so the caller may then align each build's calls as one sequence (whole=True),
and must report that it did. Each procedure's System far-call targets become entry indices
(an address shared by several entries maps to the LOWEST index, on both sides; a target that
is no entry address is dropped and reported via `nonentry`). The two index lists are aligned
with difflib.SequenceMatcher(autojunk=False): an equal block counts `agree` per index only
when it is at least 2 calls long, or is 1 call with sequence boundaries on both sides (the
whole of both sequences); a lone match next to an insert, delete or replace is an LCS
accident (6.0 [9 10] vs 7.x [5 9] matches 9) and counts nothing (ruling, fix round 3); a replace
whose two sides have EQUAL length pairs its calls positionally and counts `disagree` for every
6.0 index in it, and ONLY the 6.0 side (controller ruling, 2026-12-08): a 7.0 call to j where
6.0 calls k shows that 6.0's routine at k does another job, and says nothing about 6.0's
routine at j. A replace whose sides differ in length is AMBIGUOUS and counts nothing (ruling,
fix round 2): it pairs nothing positionally, and it is often a delete beside an insert that
difflib merged (measured: TP 6.0 PROBE87's [RangeCheck] against 7.0's [FExtReal FRealExt],
6.0's {$R+} check of a Boolean that 7.0 omits next to conversions 6.0 does inline). Inserts and deletes count nothing (one
compiler inlined or added a call). `drop7` removes 7.0 calls to entries only
7.x syntax reaches before aligning, so guarded ({$IFNDEF VER60}) code cannot turn an insert
into a replace.
"""
import csv
import difflib
from dataclasses import dataclass
from pathlib import Path

from .names import NameRow
from .tpu import SystemUnit
from .validate import linear

SYSTEM = "System"
NAMED_TIERS = ("exact", "same-code", "same-slot", "hand")
TIERS = NAMED_TIERS + ("reused", "unverified", "unnamed")
# Sources a full-link System names CSV may carry: the named tiers, plus `carried` (tpcarry:
# a 6.0 1990 name on byte-identical 6.0 1991 code). Not a tier: assign_tiers never makes it.
NAME_SOURCES = NAMED_TIERS + ("carried",)
HAND_HEADER = ["index", "name", "evidence", "reviewer"]
REVIEWED = "controller+review"
REVIEWERS = ("pending", REVIEWED)  # the only reviewer values a hand row may carry
# 7.x entries that only 7.x-only syntax reaches, so only {$IFNDEF VER60} probe code calls them
# (SYSTEM.PAS, MSDOS branch): FindMethod/CallMethod 138-139 (dynamic methods), ReadPChar/
# WritePChar 140-141, AssignTextC/AssignFileC/RenameFileC 142-144 (PChar file names),
# StrIntC..ValRealC 145-150 (Str/Val on Char arrays). LongMulOvf (9, {$Q+}) is reached only by
# PROBE7X, which is excluded whole; it is not listed because 9 is a key reused index.
SEVEN_ONLY = frozenset(range(138, 151))
FULL_LINK_SEG = 0x0000  # see full_link_addresses


class AlignError(ValueError):
    pass


@dataclass(frozen=True)
class SlotEvidence:
    agree: int = 0
    disagree: int = 0


@dataclass(frozen=True)
class Call:
    caller: str            # calling function's entry, Ghidra seg:off
    seq: int | None        # None: a procedure with no System far call
    target: int | None     # linear


@dataclass(frozen=True)
class HandRow:
    name: str
    evidence: str
    reviewer: str  # one of REVIEWERS


@dataclass(frozen=True)
class TierRow:
    index: int
    address: str
    name: str   # the applied name; "" for reused / unverified / unnamed
    tier: str


# --- inputs ---------------------------------------------------------------------------------

def read_calls(path) -> list[Call]:
    """ExportFarCalls.java output: caller_entry,seq,target_linear (empty seq/target = no call)."""
    with open(path, newline="") as f:
        r = csv.reader(f)
        if next(r, None) != ["caller_entry", "seq", "target_linear"]:
            raise ValueError(f"{path}: header is not caller_entry,seq,target_linear")
        out = []
        for n, row in enumerate(r, 2):
            if len(row) != 3:
                raise ValueError(f"{path}:{n}: expected 3 cells, got {len(row)}")
            if row[1] == "" and row[2] == "":
                out.append(Call(row[0], None, None))
            else:
                out.append(Call(row[0], int(row[1]), int(row[2], 16)))
        return out


def read_hand_rows(path) -> dict[int, HandRow]:
    """A 6.0 hand file, index,name,evidence,reviewer -> {entry index: HandRow}, every row
    whatever its reviewer. Read for both 6.0 releases when the names were derived:
    hand-names-60.csv (10-23-1990) and hand-names-60-1991.csv (6-11-1991), derivation inputs
    not shipped (their result is data/reports/names-60-*.csv); the index is that
    release's System entry index. Raises on a bad header, a short row, an empty cell, a
    repeated index or a reviewer not in REVIEWERS."""
    with open(path, newline="") as f:
        r = csv.reader(f)
        if next(r, None) != HAND_HEADER:
            raise ValueError(f"{path}: header is not {','.join(HAND_HEADER)}")
        out: dict[int, HandRow] = {}
        for n, row in enumerate(r, 2):
            if len(row) != 4 or not row[0].strip().isdigit() or not all(c.strip() for c in row[1:3]):
                raise ValueError(f"{path}:{n}: expected index,name,evidence,reviewer")
            if row[3].strip() not in REVIEWERS:
                raise ValueError(f"{path}:{n}: reviewer {row[3]!r} is not one of "
                                 f"{', '.join(REVIEWERS)}")
            k = int(row[0])
            if k in out:
                raise ValueError(f"{path}:{n}: index {k} listed twice")
            out[k] = HandRow(row[1].strip(), row[2].strip(), row[3].strip())
        return out


def read_hand(path) -> dict[int, str]:
    """The hand NAMES: {6.0 entry index: name} for the rows the controller has reviewed
    (reviewer == REVIEWED). `pending` rows name nothing."""
    return hand_names(read_hand_rows(path))


def hand_names(rows: dict[int, HandRow]) -> dict[int, str]:
    """{index: name} for the reviewed rows only (reviewer == REVIEWED); `pending` rows name
    nothing. The one filter both `read_hand` and tptiers use."""
    return {k: h.name for k, h in rows.items() if h.reviewer == REVIEWED}


def read_hashes(path, entries: dict[int, str]) -> dict[int, str]:
    """ExportRangeFidHashes.java output -> {entry index: full hash} for entries whose address
    is a Ghidra function start with a full hash (bodies under 4 code units have none)."""
    by_addr: dict[str, str] = {}
    with open(path, newline="") as f:
        for row in csv.DictReader(f):
            if row["full_hash"]:
                by_addr[row["entry"]] = row["full_hash"]
    return {k: by_addr[a] for k, a in entries.items() if a in by_addr}


# --- exact ----------------------------------------------------------------------------------

def extents(unit: SystemUnit) -> dict[int, tuple[int, int, int]]:
    """Entry index -> (block, start, end) per the EXACT EXTENT rule; dummies are left out."""
    offs: dict[int, set[int]] = {}
    for e in unit.entries:
        if e.block is not None:
            offs.setdefault(e.block, set()).add(e.offset)
    out = {}
    for e in unit.entries:
        if e.block is None:
            continue
        later = [o for o in offs[e.block] if o > e.offset]
        out[e.index] = (e.block, e.offset, min(later) if later else unit.blocks[e.block].size)
    return out


def _span(unit: SystemUnit, ext: tuple[int, int, int]) -> tuple[bytes, frozenset[int]]:
    b, lo, hi = ext
    blk = unit.blocks[b]
    if blk.fixups is None:
        raise ValueError(f"block {b} has no fixup list")
    return blk.code[lo:hi], frozenset(p - lo for p in blk.fixups if lo <= p < hi)


def unmasked_bytes(unit: SystemUnit, index: int) -> int:
    """How many bytes of the entry's extent an `exact` comparison actually compares."""
    code, mask = _span(unit, extents(unit)[index])
    return len(code) - len(mask)


def full_link_addresses(unit: SystemUnit) -> dict[int, str]:
    """Entry index -> address in the FULL-LINK layout: every block back to back in block-map
    order (the linker's measured rule, tpnames.place_blocks, applied to all blocks) in one
    segment at FULL_LINK_SEG (0000:0000). No EXE has this layout; it is the one address space
    that holds every entry, so a names CSV keyed by it has a collision only for true aliases.
    Segment 0000 lies below every loaded program (MZ images load at 1000:0000), so a names
    CSV in this space fed to a real program by mistake names nothing (ApplyNames skips: no
    code there) instead of stamping System names onto the program's own code at 1000:xxxx."""
    starts, pos = [], 0
    for b in unit.blocks:
        starts.append(pos)
        pos += b.size
    if pos > 0x10000:
        raise ValueError(f"System code ({pos:#x} bytes) does not fit one segment")
    return {e.index: f"{FULL_LINK_SEG:04x}:{starts[e.block] + e.offset:04x}"
            for e in unit.entries if e.block is not None}


MIN_EXACT_BYTES = 4  # unmasked compared bytes `exact` needs (ruling, fix round 3)


def exact_indices(unit6: SystemUnit, unit7: SystemUnit) -> set[int]:
    x6, x7 = extents(unit6), extents(unit7)
    out = set()
    for k in x6.keys() & x7.keys():
        c6, m6 = _span(unit6, x6[k])
        c7, m7 = _span(unit7, x7[k])
        if len(c6) != len(c7) or len(c6) - len(m6) < MIN_EXACT_BYTES or m6 != m7:
            continue
        if all(i in m6 or c6[i] == c7[i] for i in range(len(c6))):
            out.add(k)
    return out


# --- call-site alignment --------------------------------------------------------------------

def _index_of(entries: dict[int, str]) -> dict[int, int]:
    out: dict[int, int] = {}
    for k in sorted(entries):
        out.setdefault(linear(entries[k]), k)
    return out


def _procedures(calls: list[Call], idx: dict[int, int], side: str, drop: frozenset[int],
                nonentry: list | None) -> list[tuple[str, list[int]]]:
    procs: dict[str, list[int]] = {}
    for c in calls:
        seq = procs.setdefault(c.caller, [])
        if c.target is None:
            continue
        k = idx.get(c.target)
        if k is None:
            if nonentry is not None:
                nonentry.append((side, c.caller, c.target))
            continue
        if k not in drop:
            seq.append(k)
    return sorted(procs.items(), key=lambda kv: linear(kv[0]))


def align_calls(calls6: list[Call], calls7: list[Call], entries6: dict[int, str],
                entries7: dict[int, str], drop7: frozenset[int] = frozenset(),
                conflicts: list | None = None, nonentry: list | None = None,
                whole: bool = False, classes: dict | None = None) -> dict[int, SlotEvidence]:
    """Per-index call-site evidence from one probe built by both versions (module doc).

    whole=True aligns each build's calls as ONE sequence (procedures concatenated in address
    order) instead of pairing procedures; for builds whose Ghidra function boundaries differ
    (the caller decides, and reports it). Callers are then reported as the first procedure's.

    `classes`, if given, receives per index the agree evidence by class: {"run": n} from
    equal blocks of length >= 2, {"lone": n} from a length-1 equal block that is the whole of
    both sequences, {"dropped": n} from a length-1 equal block next to an insert, delete or
    replace (not counted as agree).
    `conflicts` receives (caller6, caller7, indices6, indices7, "paired"|"ambiguous") per
    replace; `nonentry`
    receives (side "6"/"7", caller, target_linear) per call to a non-entry System address."""
    p6 = _procedures(calls6, _index_of(entries6), "6", frozenset(), nonentry)
    p7 = _procedures(calls7, _index_of(entries7), "7", drop7, nonentry)
    if whole:
        p6 = [(p6[0][0] if p6 else "", [k for _, s in p6 for k in s])]
        p7 = [(p7[0][0] if p7 else "", [k for _, s in p7 for k in s])]
    if len(p6) != len(p7):
        raise AlignError(f"{len(p6)} procedures in the 6.0 build, {len(p7)} in the 7.x build: "
                         f"cannot pair them in order")
    agree: dict[int, int] = {}
    disagree: dict[int, int] = {}
    for (c6, s6), (c7, s7) in zip(p6, p7):
        sm = difflib.SequenceMatcher(None, s6, s7, autojunk=False)
        ops = sm.get_opcodes()
        for i, (op, a0, a1, b0, b1) in enumerate(ops):
            if op == "equal":
                if a1 - a0 >= 2:
                    cls = "run"
                elif len(ops) == 1:
                    cls = "lone"   # sequence boundaries on both sides
                else:
                    cls = "dropped"
                for k in s6[a0:a1]:
                    if cls != "dropped":
                        agree[k] = agree.get(k, 0) + 1
                    if classes is not None:
                        c = classes.setdefault(k, {})
                        c[cls] = c.get(cls, 0) + 1
            elif op == "replace":
                paired = a1 - a0 == b1 - b0
                if paired:
                    for k in s6[a0:a1]:
                        disagree[k] = disagree.get(k, 0) + 1
                if conflicts is not None:
                    conflicts.append((c6, c7, tuple(s6[a0:a1]), tuple(s7[b0:b1]),
                                      "paired" if paired else "ambiguous"))
    return {k: SlotEvidence(agree.get(k, 0), disagree.get(k, 0))
            for k in sorted(agree.keys() | disagree.keys())}


def merge_evidence(parts) -> dict[int, SlotEvidence]:
    out: dict[int, SlotEvidence] = {}
    for ev in parts:
        for k, e in ev.items():
            o = out.get(k, SlotEvidence())
            out[k] = SlotEvidence(o.agree + e.agree, o.disagree + e.disagree)
    return dict(sorted(out.items()))


# --- tiers ----------------------------------------------------------------------------------

def assign_tiers(entries6: dict[int, str], exact: set[int], hashes6: dict[int, frozenset[str]],
                 hashes7: dict[int, frozenset[str]], names7: dict[int, str],
                 evidence: dict[int, SlotEvidence], hand: dict[int, str]) -> list[TierRow]:
    """One TierRow per 6.0 entry (index -> Ghidra address), in index order (module doc).

    names7 is {7.x entry index: SYSTEM.PAS name}, i.e. 1..len(externals)."""
    owners7 = _owners(hashes7)
    conflicts = hash_conflicts(hashes6, hashes7)
    out = []
    for k in sorted(entries6):
        a = entries6[k]
        ev = evidence.get(k, SlotEvidence())
        if k in hand:
            out.append(TierRow(k, a, hand[k], "hand"))
        elif k not in names7:
            out.append(TierRow(k, a, "", "unnamed"))
        elif k in exact:
            out.append(TierRow(k, a, names7[k], "exact"))
        elif k in conflicts:
            out.append(TierRow(k, a, "", "unverified"))
        elif any(owners7.get(h) == {k} for h in hashes6.get(k, frozenset())):
            out.append(TierRow(k, a, names7[k], "same-code"))
        elif ev.agree >= 1 and ev.disagree == 0:
            out.append(TierRow(k, a, names7[k], "same-slot"))
        elif ev.disagree > 0:
            out.append(TierRow(k, a, "", "reused"))
        else:
            out.append(TierRow(k, a, "", "unverified"))
    return out


def _owners(hashes7: dict[int, frozenset[str]]) -> dict[str, set[int]]:
    owners7: dict[str, set[int]] = {}
    for j, hs in hashes7.items():
        for h in hs:
            owners7.setdefault(h, set()).add(j)
    return owners7


def hash_conflicts(hashes6: dict[int, frozenset[str]],
                   hashes7: dict[int, frozenset[str]]) -> dict[int, list[int]]:
    """{6.0 index k: sorted 7.x indices j != k} for every k with a hash owned by exactly one
    7.x index j other than k (the same-code CONFLICT rule, module doc)."""
    owners7 = _owners(hashes7)
    out: dict[int, list[int]] = {}
    for k, hs in hashes6.items():
        js = sorted({j for h in hs for o in [owners7.get(h, set())] if len(o) == 1
                     for j in o if j != k})
        if js:
            out[k] = js
    return dict(sorted(out.items()))


def cross_index_hash_pairs(hashes6: dict[int, frozenset[str]],
                           hashes7: dict[int, frozenset[str]]) -> list[tuple[int, int, str]]:
    """(6.0 index, 7.x index, hash) for every equal full hash at DIFFERENT indices."""
    by_hash: dict[str, list[int]] = {}
    for k, hs in hashes7.items():
        for h in hs:
            by_hash.setdefault(h, []).append(k)
    return sorted((k6, k7, h) for k6, hs in hashes6.items() for h in hs
                  for k7 in by_hash.get(h, []) if k7 != k6)


def name_rows(tiers: list[TierRow]) -> tuple[list[NameRow], list[tuple[int, str, str]]]:
    """Names CSV rows for the named tiers, one per address: the LOWEST index wins (as
    tpnames.system_rows); each loser is returned as (index, name, winner's name)."""
    rows: list[NameRow] = []
    seen: dict[str, str] = {}
    dropped = []
    for t in sorted(tiers, key=lambda t: t.index):
        if t.tier not in NAMED_TIERS:
            continue
        if t.address in seen:
            dropped.append((t.index, t.name, seen[t.address]))
            continue
        seen[t.address] = t.name
        rows.append(NameRow(t.address, t.name, SYSTEM, t.tier))
    return rows, dropped


def read_entries(path: Path) -> dict[int, str]:
    """ENTRIES.csv (tpnames): index,address,block,linked_size -> {index: address}."""
    with open(path, newline="") as f:
        return {int(r["index"]): r["address"] for r in csv.DictReader(f)}


def exe_rows(tier_rows: list[NameRow], full_link: dict[int, str],
             entries: dict[int, str]) -> list[NameRow]:
    """One EXE's System name rows from the full-link tier names (data/reports/names-60-1990.csv,
    or tpcarry's data/reports/names-60-1991.csv, whose `source` may also be `carried`).

    The tier CSV is keyed by FULL-LINK address (`full_link_addresses`), one row per address;
    an EXE's ENTRIES.csv (tpnames) gives index -> EXE address. So entry k is named by the
    tier row at full_link[k], placed at entries[k], keeping the tier in `source`. Entries
    whose full-link address has no tier row (reused, unverified, unnamed) get no row; indices
    aliasing one address give one row. Sorted by EXE address.

    Raises ValueError on: a tier row that is not System or not a named tier, two tier rows at
    one address, a tier address that is no entry's full-link address, an EXE entry index the
    TPU does not have, or two different names landing on one EXE address.
    """
    known = set(full_link.values())
    by_full: dict[str, NameRow] = {}
    for r in tier_rows:
        if r.unit != SYSTEM or r.source not in NAME_SOURCES:
            raise ValueError(f"tier row {r.address} {r.name}: unit {r.unit!r} source "
                             f"{r.source!r} is not a System name of a named tier")
        if r.address not in known:
            raise ValueError(f"tier row {r.address} {r.name}: no entry has that full-link address")
        if r.address in by_full:
            raise ValueError(f"tier address {r.address} listed twice")
        by_full[r.address] = r
    out: dict[str, NameRow] = {}
    for k in sorted(entries):
        if k not in full_link:
            raise ValueError(f"EXE entry index {k} is not a placed System entry of the TPU")
        t = by_full.get(full_link[k])
        if t is None:
            continue
        a = entries[k]
        if a in out:
            if out[a].name != t.name:
                raise ValueError(f"EXE address {a}: two names {out[a].name!r} and {t.name!r}")
            continue
        out[a] = NameRow(a, t.name, t.unit, t.source)
    return [out[a] for a in sorted(out, key=linear)]
