"""xmatch: 5.5 System names from 6.0 (10-23-1990) by identical code (synthetic + real)."""
import subprocess
from pathlib import Path

import pytest

from tpfidb import xmatch
from tpfidb.names import read_names
from tpfidb.tpu import Block, Entry, Reloc, SystemUnit
from tpfidb.xmatch import R_NO_TWIN, R_UNDECODED
from test_tpu import _tpu

ROOT = Path(__file__).parent.parent
SCRIPT = ROOT / "scripts" / "tpxmatch"
TPL55 = ROOT / "local" / "tp" / "55" / "TURBO.TPL"
TPL90 = ROOT / "local" / "tp" / "60-1990" / "TURBO.TPL"
TPL91 = ROOT / "local" / "tp" / "60-1991" / "TURBO.TPL"
NAMES90 = ROOT / "reports" / "names-60-1990.csv"
NAMES91 = ROOT / "reports" / "names-60-1991.csv"
HAND55 = ROOT / "inputs" / "hand-names-55.csv"
NAMES55 = ROOT / "reports" / "names-55.csv"
REPORT55 = ROOT / "reports" / "xmatch-55.md"
SRC90 = ROOT / "inputs" / "rtl-names-60-1990.csv"
SRC55 = ROOT / "inputs" / "rtl-names-55.csv"
SRC50 = ROOT / "inputs" / "rtl-names-50.csv"


def _unit(blocks, entries, relocs=None, sig="TPU9"):
    """blocks: code bytes; entries: (block, offset) from index 1; relocs: block -> [Reloc]
    (each block's fixups are its records' patch and patch+1)."""
    relocs = relocs or {}
    out = []
    for i, c in enumerate(blocks):
        rs = tuple(relocs.get(i, ()))
        out.append(Block(i, len(c), c, sorted({p for r in rs for p in (r.patch, r.patch + 1)}),
                         rs))
    return SystemUnit(sig, out, [Entry(k + 1, b, o) for k, (b, o) in enumerate(entries)])


def _code(n, seed):
    return bytes((seed + 7 * i) & 0xFF for i in range(n))


X = _code(16, 0x11)
Y = _code(16, 0x51)
Z = _code(16, 0x91)


def _call(entry, patch=2, sig="TPU9"):
    """A type-0x10 entry-ref record calling `entry`."""
    return Reloc(0x10, entry * (4 if sig == "TPU6" else 8), 0, patch)


# --- match: the fixed point ---------------------------------------------------------------

def test_identical_entry_at_another_index_is_matched():
    old = _unit([X, Y], [(0, 0), (1, 0)])
    new = _unit([Z, X, Y], [(0, 0), (1, 0), (2, 0)])
    pairs, why = xmatch.match(new, old)
    assert pairs == {2: frozenset({1}), 3: frozenset({2})}
    assert why == {1: "no old entry with equal bytes, fixups and relocations"}


def test_reloc_target_differs_is_not_matched():
    old = _unit([X], [(0, 0)], {0: [Reloc(0xD0, 0, 5, 2)]})
    new = _unit([X], [(0, 0)], {0: [Reloc(0xD0, 0, 6, 2)]})
    pairs, why = xmatch.match(new, old)
    assert pairs == {} and why == {1: "no old entry with equal bytes, fixups and relocations"}


def test_entry_ref_scaled_by_record_size_is_matched():
    # TPU6 ref 8 (4-byte records) and TPU9 ref 16 (8-byte records) both name entry 2
    old = _unit([X, Y], [(0, 0), (1, 0)], {0: [_call(2)]})
    new = _unit([X, Y], [(0, 0), (1, 0)], {0: [_call(2, sig="TPU6")]}, sig="TPU6")
    assert old.blocks[0].relocs[0].ref == 16 and new.blocks[0].relocs[0].ref == 8
    pairs, why = xmatch.match(new, old)
    assert pairs == {1: frozenset({1}), 2: frozenset({2})} and why == {}


def test_call_to_unmatched_entry_drops_the_caller():
    # 1 calls 2, 3 calls 1; 2 changed: 1 drops, and so does 3 (the drop cascades)
    old = _unit([X, Y, Z], [(0, 0), (1, 0), (2, 0)], {0: [_call(2)], 2: [_call(1)]})
    new = _unit([X, Y[:5] + b"\x00" + Y[6:], Z], [(0, 0), (1, 0), (2, 0)],
                {0: [_call(2)], 2: [_call(1)]})
    pairs, why = xmatch.match(new, old)
    assert pairs == {}
    assert why[1] == "calls/jumps to 2 not matched to the corresponding old entry"
    assert why[3] == "calls/jumps to 1 not matched to the corresponding old entry"


def test_mutual_calls_both_kept():
    rel = {0: [_call(2)], 1: [_call(1)]}
    old = _unit([X, Y], [(0, 0), (1, 0)], rel)
    new = _unit([X, Y], [(0, 0), (1, 0)], rel)
    pairs, why = xmatch.match(new, old)
    assert pairs == {1: frozenset({1}), 2: frozenset({2})} and why == {}


def test_call_to_another_index_must_be_the_matched_one():
    # new 1 calls new 3 (= old 2's code), old 1 calls old 2: matched, since (3, 2) is a pair
    old = _unit([X, Y], [(0, 0), (1, 0)], {0: [_call(2)]})
    new = _unit([X, Z, Y], [(0, 0), (1, 0), (2, 0)], {0: [_call(3)]})
    pairs, _ = xmatch.match(new, old)
    assert pairs == {1: frozenset({1}), 3: frozenset({2})}
    # ...but calling new 2 (no twin of old 2) drops it
    new2 = _unit([X, Z, Y], [(0, 0), (1, 0), (2, 0)], {0: [_call(2)]})
    pairs, why = xmatch.match(new2, old)
    assert 1 not in pairs and "calls/jumps to 2" in why[1]


def _jump_pair(entry2_bytes):
    """Block 0 = X: entry 1 at 0, entry 2 at 8; entry 1 jumps (0x50) to offset 10 = entry 2+2."""
    jump = {0: [Reloc(0x50, 0, 10, 2)]}
    old = _unit([X], [(0, 0), (0, 8)], jump)
    new = _unit([X[:8] + entry2_bytes], [(0, 0), (0, 8)], jump)
    return new, old


def test_out_of_extent_jump_needs_matched_target():
    new, old = _jump_pair(X[8:])
    pairs, why = xmatch.match(new, old)
    assert pairs == {1: frozenset({1}), 2: frozenset({2})}
    new, old = _jump_pair(X[8:12] + b"\x00" + X[13:])
    pairs, why = xmatch.match(new, old)
    assert pairs == {}
    assert why[1] == "calls/jumps to 2 not matched to the corresponding old entry"


def test_in_extent_target_is_compared_relative():
    # a jump inside the extent compares target - lo: equal at different block offsets
    old = _unit([Y + X], [(0, 0), (0, 16)], {0: [Reloc(0x50, 0, 20, 18)]})
    new = _unit([X], [(0, 0)], {0: [Reloc(0x50, 0, 4, 2)]})
    pairs, _ = xmatch.match(new, old)
    assert pairs == {1: frozenset({2})}


def test_too_few_unmasked_bytes_is_not_matched():
    code = bytes([0xE8, 0, 0, 0xCB, 0xC3])  # 5 bytes, 2 masked: 3 compared
    rel = {0: [Reloc(0x50, 0, 0, 1)]}  # a decoded (own-block, in-extent) record
    u = _unit([code], [(0, 0)], rel)
    assert xmatch.match(u, u) == ({}, {1: "< MIN_EXACT_BYTES unmasked"})
    u4 = _unit([code + b"\x90"], [(0, 0)], rel)  # 4 compared: enough
    assert xmatch.match(u4, u4) == ({1: frozenset({1})}, {})


def test_dummy_entry_has_no_extent():
    u = SystemUnit("TPU9", [Block(0, 16, X, [], ())], [Entry(1, 0, 0), Entry(2, None, 0)])
    assert xmatch.match(u, u) == ({1: frozenset({1})}, {2: "no extent"})


def test_self_ref_to_other_block_raises():
    u = _unit([X, Y], [(0, 0), (1, 0)], {0: [Reloc(0x50, 8, 0, 2)]})
    with pytest.raises(ValueError, match="block"):
        xmatch.match(u, u)
    bad = _unit([X], [(0, 0)], {0: [Reloc(0x10, 12, 0, 2)]})  # 12 % 8 != 0
    with pytest.raises(ValueError, match="entry"):
        xmatch.match(bad, bad)


def test_pre_entry_target_compares_region_bytes():
    # block 0: 4 pre-entry bytes, then entry 1 at 4, which points (0x50) at offset 2
    rel = {0: [Reloc(0x50, 0, 2, 6)]}
    old = _unit([b"\x01\x02\x03\x04" + X], [(0, 4)], rel)
    same = _unit([b"\x01\x02\x03\x04" + X], [(0, 4)], rel)
    other = _unit([b"\x01\x02\x09\x04" + X], [(0, 4)], rel)
    assert xmatch.match(same, old)[0] == {1: frozenset({1})}
    assert xmatch.match(other, old) == (
        {}, {1: "no old entry with equal bytes, fixups and relocations"})


def test_unresolvable_own_block_target_is_a_reason():
    # entry 1 at 0..8 of a 16-byte block has a neighbour at 8; target 30 is past
    # the block, so no extent holds it and it is not before the first entry
    u = _unit([X + bytes(8)], [(0, 0), (0, 8)], {0: [Reloc(0x50, 0, 30, 2)]})
    _, why = xmatch.match(u, u)
    assert why[1] == "unresolvable own-block target"


def test_canonical_orders_refs_by_patch():
    u = _unit([X, Y, Z], [(0, 0), (1, 0), (2, 0)], {0: [_call(3, 8), _call(2, 2)]})
    sig, refs = xmatch.canonical(u, xmatch.extents(u), 1)
    assert refs == [(2, 0), (3, 0)]
    assert sig[1] == (2, 3, 8, 9)


# --- name ---------------------------------------------------------------------------------

def test_two_names_is_ambiguous():
    old = _unit([X, X], [(0, 0), (1, 0)])
    new = _unit([X], [(0, 0)])
    pairs, _ = xmatch.match(new, old)
    assert pairs == {1: frozenset({1, 2})}
    assert xmatch.name(pairs, {1: "Foo", 2: "Bar"}) == ({}, {1: "ambiguous: Bar, Foo"})
    assert xmatch.name(pairs, {1: "Foo", 2: "Foo"}) == ({1: "Foo"}, {})


def test_named_and_unnamed_is_ambiguous():
    pairs = {1: frozenset({1, 2})}
    assert xmatch.name(pairs, {1: "Foo"}) == ({}, {1: "also matches unnamed old 2"})
    assert xmatch.name(pairs, {}) == ({}, {1: "matches only unnamed old 1, 2"})


def test_aliases_share_a_name_and_one_row():
    # old 1 and 2 alias one offset (both named Foo by their one address)
    old = _unit([X], [(0, 0), (0, 0)])
    new = _unit([X], [(0, 0)])
    pairs, _ = xmatch.match(new, old)
    assert pairs == {1: frozenset({1, 2})}
    assert xmatch.name(pairs, {1: "Foo", 2: "Foo"}) == ({1: "Foo"}, {})


# --- describe and hand candidates ---------------------------------------------------------

def test_describe_resolves_entry_and_block_refs():
    u = _unit([b"\x01\x02\x03\x04" + X], [(0, 4), (0, 12)], sig="TPU6")
    assert xmatch.describe(u, 0, Reloc(0x10, 8, 0, 6)) == "entry 2"
    assert xmatch.describe(u, 0, Reloc(0x00, 4, 0, 6)) == "entry 1"
    assert xmatch.describe(u, 0, Reloc(0x50, 0, 14, 6)) == "block 0 +0xe (entry 2 +0x2)"
    assert xmatch.describe(u, 0, Reloc(0x60, 0, 4, 6)) == "block 0 +0x4 (entry 1 +0x0)"
    assert xmatch.describe(u, 0, Reloc(0x50, 0, 2, 6)) == "block 0 +0x2 (pre-entry region)"
    assert xmatch.describe(u, 0, Reloc(0xD0, 0, 0x1F, 6)) == \
        "data offset 0x1f (undecoded type 0xD0)"
    assert xmatch.describe(u, 0, Reloc(0x90, 3, 0x44, 6)) == \
        "ref 0x3 target 0x44 (undecoded type 0x90)"
    assert xmatch.describe(u, 0, Reloc(0xA0, 3, 0x44, 6)) == \
        "ref 0x3 target 0x44 (undecoded type 0xA0)"


def _cands(new, old, named):
    pairs, _ = xmatch.match(new, old)
    return xmatch.hand_candidates(new, old, pairs, named)


def test_hand_candidate_lists_differing_callees():
    # 1 calls 2 in both; 2 changed bytes, so 1 is not matched: a candidate by its callee
    old = _unit([X, Y], [(0, 0), (1, 0)], {0: [_call(2)]})
    new = _unit([X, Y[:5] + b"\x00" + Y[6:]], [(0, 0), (1, 0)], {0: [_call(2, sig="TPU6")]},
                sig="TPU6")
    c = _cands(new, old, {1: "Foo", 2: "Bar"})
    assert sorted(c) == [1]
    assert c[1].name == "Foo" and c[1].old == [1]
    assert c[1].callee_diffs == [(2, 2)] and c[1].reloc_diffs == []


def test_hand_candidate_lists_differing_relocs_raw_and_resolved():
    old = _unit([X], [(0, 0)], {0: [Reloc(0xD0, 0, 5, 2), Reloc(0x90, 1, 2, 8)]})
    new = _unit([X], [(0, 0)], {0: [Reloc(0xD0, 0, 6, 2), Reloc(0x90, 1, 2, 8)]})
    c = _cands(new, old, {1: "Foo"})
    assert sorted(c) == [1] and c[1].callee_diffs == []
    (d,) = c[1].reloc_diffs
    assert d.p == 2
    assert d.new == Reloc(0xD0, 0, 6, 2) and d.old == Reloc(0xD0, 0, 5, 2)
    assert d.new_points_at == "data offset 0x6 (undecoded type 0xD0)"
    assert d.old_points_at == "data offset 0x5 (undecoded type 0xD0)"


def test_undecoded_record_is_never_carried_but_a_hand_candidate():
    """UNDECODED GATE: an undecoded (type 0x90/0xA0/0xD0) record equal raw on both sides is no
    proof of the same object: not matched, and a hand candidate listing the record."""
    rec = Reloc(0xD0, 0, 5, 2)
    u = _unit([X], [(0, 0)], {0: [rec]})
    assert xmatch.match(u, u) == ({}, {1: R_UNDECODED})
    c = _cands(u, u, {1: "Foo"})
    assert sorted(c) == [1]
    assert (c[1].name, c[1].old, c[1].clause) == ("Foo", [1], "undecoded")
    assert c[1].reloc_diffs == [] and c[1].callee_diffs == []
    (d,) = c[1].undecoded
    assert (d.p, d.new, d.old) == (2, rec, rec)
    assert d.new_points_at == d.old_points_at == "data offset 0x5 (undecoded type 0xD0)"


def test_caller_of_an_undecoded_entry_is_not_carried():
    # 1 calls 2; 2 holds an undecoded record, so 2 is never paired and 1 drops by its callee
    rel = {0: [_call(2)], 1: [Reloc(0x90, 0x10, 6, 4)]}
    u = _unit([X, Y], [(0, 0), (1, 0)], rel)
    pairs, why = xmatch.match(u, u)
    assert pairs == {}
    assert why == {1: "calls/jumps to 2 not matched to the corresponding old entry",
                   2: R_UNDECODED}
    c = _cands(u, u, {1: "Foo", 2: "Bar"})
    assert c[1].clause == "twin" and c[1].callee_diffs == [(2, 2)] and c[1].undecoded == []
    assert c[2].clause == "undecoded" and [d.p for d in c[2].undecoded] == [4]


def test_twin_lists_equal_undecoded_records_apart_from_its_diffs():
    eq = Reloc(0xA0, 0x8, 3, 8)
    old = _unit([X], [(0, 0)], {0: [Reloc(0xD0, 0, 5, 2), eq]})
    new = _unit([X], [(0, 0)], {0: [Reloc(0xD0, 0, 6, 2), eq]})
    c = _cands(new, old, {1: "Foo"})
    assert c[1].clause == "twin"
    assert [d.p for d in c[1].reloc_diffs] == [2]
    assert [(d.p, d.new, d.old) for d in c[1].undecoded] == [(8, eq, eq)]


def test_carried_entry_is_no_hand_candidate():
    u = _unit([X], [(0, 0)], {0: [Reloc(0x50, 0, 5, 2)]})
    assert _cands(u, u, {1: "Foo"}) == {}


def test_ambiguous_entry_is_no_hand_candidate():
    old = _unit([X, X], [(0, 0), (1, 0)], {0: [Reloc(0xD0, 0, 5, 2)], 1: [Reloc(0xD0, 0, 5, 2)]})
    new = _unit([X], [(0, 0)], {0: [Reloc(0xD0, 0, 6, 2)]})
    assert _cands(new, old, {1: "Foo", 2: "Bar"}) == {}
    # the same twins sharing one name are one candidate
    c = _cands(new, old, {1: "Foo", 2: "Foo"})
    assert sorted(c) == [1] and c[1].old == [1, 2]


def test_twin_of_unnamed_old_entry_is_no_hand_candidate():
    old = _unit([X, X], [(0, 0), (1, 0)], {0: [Reloc(0xD0, 0, 5, 2)], 1: [Reloc(0xD0, 0, 5, 2)]})
    new = _unit([X], [(0, 0)], {0: [Reloc(0xD0, 0, 6, 2)]})
    assert _cands(new, old, {1: "Foo"}) == {}
    assert _cands(new, old, {}) == {}


def test_hand_candidate_needs_min_exact_bytes():
    # the twin clause needs MIN_EXACT_BYTES; the thunk clause (below it) needs equal canonical
    # relocations, which a differing 0xD0 target is not
    code = bytes([0xE8, 0, 0, 0xCB, 0xC3])  # 3 unmasked
    old = _unit([code], [(0, 0)], {0: [Reloc(0xD0, 0, 5, 1)]})
    new = _unit([code], [(0, 0)], {0: [Reloc(0xD0, 0, 6, 1)]})
    assert _cands(new, old, {1: "Foo"}) == {}
    old4 = _unit([code + b"\x90"], [(0, 0)], {0: [Reloc(0xD0, 0, 5, 1)]})
    new4 = _unit([code + b"\x90"], [(0, 0)], {0: [Reloc(0xD0, 0, 6, 1)]})
    assert sorted(_cands(new4, old4, {1: "Foo"})) == [1]


T = bytes([0x9A, 0, 0, 0xCB])  # a 4-byte thunk: its call is masked, 2 bytes unmasked


def _thunks(new_callees, old_callees, new_y=Y):
    """Entries: thunks 1..n (one block each) calling the given entries, then X and Y (the two
    entries after the thunks). Old is TPU9, new TPU6."""
    def unit(callees, y, sig):
        n = len(callees)
        rel = {i: [_call(c, 1, sig)] for i, c in enumerate(callees)}
        return _unit([T] * n + [X, y], [(i, 0) for i in range(n + 2)], rel, sig)
    return unit(new_callees, new_y, "TPU6"), unit(old_callees, Y, "TPU9")


def test_thunk_singled_out_by_callee_is_a_candidate():
    # 5.5's RCmp/RFloat: both old thunks are masked twins of both new ones; the callee
    # (a final pair) singles out one old thunk for each
    new, old = _thunks([3, 4], [3, 4])
    c = _cands(new, old, {1: "RCmp", 2: "RFloat", 3: "RealCmp", 4: "RealFloat"})
    assert sorted(c) == [1, 2]
    assert (c[1].name, c[1].old, c[1].clause, c[1].call_targets) == ("RCmp", [1], "thunk",
                                                                      [(3, 3)])
    assert (c[2].name, c[2].old, c[2].call_targets) == ("RFloat", [2], [(4, 4)])
    assert c[1].reloc_diffs == [] and c[1].callee_diffs == []


def test_thunk_with_unmatched_callee_is_no_candidate():
    # one old thunk only, so nothing but the callee check can reject it
    new, old = _thunks([3], [3], new_y=Y[:5] + b"\x00" + Y[6:])
    assert xmatch.match(new, old)[1][3] == R_NO_TWIN
    assert _cands(new, old, {1: "RCmp", 3: "RealCmp"}) == {}


def test_thunk_needs_one_named_old_routine():
    new, old = _thunks([3, 3], [3, 3])  # both old thunks call 3: code cannot tell them apart
    assert _cands(new, old, {1: "RCmp", 2: "RFloat", 3: "RealCmp"}) == {}
    new, old = _thunks([3, 4], [3, 4])
    assert sorted(_cands(new, old, {2: "RFloat", 3: "A", 4: "B"})) == [2]  # old 1 unnamed


def test_two_0x90_records_differing_only_in_ref_do_not_match():
    old = _unit([X], [(0, 0)], {0: [Reloc(0x90, 0x10, 6, 2), Reloc(0x90, 0x10, 6, 8)]})
    new = _unit([X], [(0, 0)], {0: [Reloc(0x90, 0x10, 6, 2), Reloc(0x90, 0x20, 6, 8)]})
    assert xmatch.match(new, old) == ({}, {1: R_NO_TWIN})
    # equal raw, but undecoded: never carried (UNDECODED GATE)
    assert xmatch.match(old, old) == ({}, {1: R_UNDECODED})


def test_twin_section_lists_uncarried_byte_twin():
    # new 1 = old 1 by bytes and fixups, but a record differs: an uncarried twin of old 1.
    # new 2 = old 2 exactly: carried, so not listed.
    old = _unit([X, Y], [(0, 0), (1, 0)], {0: [Reloc(0xD0, 0, 5, 2)]})
    new = _unit([X, Y], [(0, 0), (1, 0)], {0: [Reloc(0xD0, 0, 6, 2)]})
    pairs, _ = xmatch.match(new, old)
    carried, _ = xmatch.name(pairs, {1: "Foo", 2: "Bar"})
    assert carried == {2: "Bar"}
    assert xmatch.masked_twins(new, old, set(carried)) == {1: [1]}


# --- CLI ----------------------------------------------------------------------------------

def _run(*args, cwd=None):
    return subprocess.run([str(SCRIPT), *map(str, args)], capture_output=True, text=True,
                          cwd=cwd)


def _fixture(tmp_path, hand_body, names_body=None):
    """old (TPU9): block 0 = X with entry 1 at 0 (calls entry 2, patch 2) and entry 2 at 8
    (0xD0 target 5, patch 10); block 1 = Y (entry 3); block 2 = Z (entry 4).
    new (TPU6): block 0 = X, entry 1 calls entry 2, entry 2's 0xD0 target is 6; block 1 = Z
    (entry 3), block 2 = Y (entry 4).
    Outcomes: new 4 carries old 3's name (Three); new 3 matches only unnamed old 4; new 2 is a
    hand candidate by its record, new 1 by its callee (2 is unmatched)."""
    old = _tpu("TPU9", blocks=[(X, [(0x10, 16, 0, 2), (0xD0, 0, 5, 10)]), (Y, []), (Z, [])],
               entries=[(0, 0), (0, 8), (1, 0), (2, 0)])
    new = _tpu("TPU6", blocks=[(X, [(0x10, 8, 0, 2), (0xD0, 0, 6, 10)]), (Z, []), (Y, [])],
               entries=[(0, 0), (0, 8), (1, 0), (2, 0)])
    p_old, p_new = tmp_path / "OLD.TPL", tmp_path / "NEW.TPL"
    p_old.write_bytes(old)
    p_new.write_bytes(new)
    names = tmp_path / "names-old.csv"
    names.write_text("address,name,unit,source\n" + (names_body if names_body is not None else
                     "0000:0000,One,System,exact\n0000:0008,Two,System,same-slot\n"
                     "0000:0010,Three,System,hand\n"))
    hand = tmp_path / "hand.csv"
    hand.write_text("index,name,evidence,reviewer\n" + hand_body)
    out, rep = tmp_path / "out.csv", tmp_path / "rep.md"
    return ["--tpl-new", p_new, "--tpl-old", p_old, "--names-old", names, "--hand", hand,
            "--out", out, "--report", rep], out, rep


def _last(r):
    return r.stdout.strip().splitlines()[-1]


def test_cli_writes_rows_and_report(tmp_path):
    args, out, rep = _fixture(tmp_path, "")
    r = _run(*args)
    assert r.returncode == 0, r.stderr
    assert out.read_text().splitlines() == ["address,name,unit,source",
                                            "0000:0020,Three,System,carried"]
    assert _last(r) == ("TPXMATCH carried=1 rows=1 hand=0 pending=0 candidates=2 ambiguous=0 "
                        "unnamed-only=1 unmatched=2")
    text = rep.read_text()
    assert "## Hand candidates (twins whose relocations or callees differ)" in text
    assert "## Old names with an unnamed new twin" in text
    # raw records and what they point at, both sides
    assert "(0xD0, 0x0, 0x6, 0xa)" in text and "(0xD0, 0x0, 0x5, 0xa)" in text
    assert "data offset 0x6 (undecoded type 0xD0)" in text
    assert "data offset 0x5 (undecoded type 0xD0)" in text
    # the differing callee, by index and name
    assert ("new 2 (not carried: no old entry with equal bytes, fixups and relocations) vs "
            "old 2 (Two)") in text
    assert "matches only unnamed old 4" in text


def test_cli_reviewed_hand_row_is_named_hand(tmp_path):
    args, out, rep = _fixture(tmp_path, "2,Two,e,controller+review\n")
    r = _run(*args)
    assert r.returncode == 0, r.stderr
    assert out.read_text().splitlines()[1:] == ["0000:0008,Two,System,hand",
                                                "0000:0020,Three,System,carried"]
    assert "hand=1 pending=0" in _last(r)
    # the twin section shows the hand state of a twin named by a reviewed row
    assert "| 2 | 0000:0008 | Two | 2 | hand (Two) | " in rep.read_text()


def test_cli_pending_hand_row_names_nothing(tmp_path):
    args, out, rep = _fixture(tmp_path, "2,Two,e,pending\n1,One,e,pending\n")
    r = _run(*args)
    assert r.returncode == 0, r.stderr
    assert "Two" not in out.read_text() and "One" not in out.read_text()
    assert "hand=0 pending=2" in _last(r)
    assert "| 2 | 0000:0008 | Two | 2 | pending | twin |" in rep.read_text()
    assert "| 2 | 0000:0008 | Two | 2 | unmatched (pending hand row Two) | " in rep.read_text()


def test_cli_hand_row_not_a_candidate_is_an_error(tmp_path):
    for body in ("4,Three,e,pending\n", "3,X,e,pending\n", "9,Typo,e,pending\n"):
        args, out, rep = _fixture(tmp_path, body)
        r = _run(*args)
        assert r.returncode == 1 and "not a hand candidate" in r.stderr, (body, r.stderr)
        assert not out.exists() and not rep.exists()


def test_cli_hand_row_with_another_name_is_an_error(tmp_path):
    args, out, rep = _fixture(tmp_path, "2,Deux,e,controller+review\n")
    r = _run(*args)
    assert r.returncode == 1 and "'Two'" in r.stderr and "'Deux'" in r.stderr
    assert not out.exists() and not rep.exists()


def test_cli_names_old_rows_are_checked(tmp_path):
    for body, needle in (("0000:0002,Odd,System,exact\n", "0000:0002"),
                         ("0000:0000,One,System,carried\n", "carried"),
                         ("0000:0000,One,Crt,exact\n", "Crt"),
                         ("0000:0000,One,System,exact\n0000:0000,Uno,System,exact\n", "twice")):
        args, out, rep = _fixture(tmp_path, "", body)
        r = _run(*args)
        assert r.returncode == 1 and needle in r.stderr and "Traceback" not in r.stderr
        assert not out.exists() and not rep.exists()


def test_cli_new_aliases_get_one_row(tmp_path):
    old = _tpu("TPU9", blocks=[(X, [])], entries=[(0, 0)])
    new = _tpu("TPU6", blocks=[(X, [])], entries=[(0, 0), (0, 0)])
    (tmp_path / "O.TPL").write_bytes(old)
    (tmp_path / "N.TPL").write_bytes(new)
    (tmp_path / "n.csv").write_text("address,name,unit,source\n0000:0000,Foo,System,exact\n")
    (tmp_path / "h.csv").write_text("index,name,evidence,reviewer\n")
    out, rep = tmp_path / "o.csv", tmp_path / "r.md"
    r = _run("--tpl-new", tmp_path / "N.TPL", "--tpl-old", tmp_path / "O.TPL", "--names-old",
             tmp_path / "n.csv", "--hand", tmp_path / "h.csv", "--out", out, "--report", rep)
    assert r.returncode == 0, r.stderr
    assert out.read_text().splitlines()[1:] == ["0000:0000,Foo,System,carried"]
    assert "carried=2 rows=1" in _last(r)


def test_cli_old_name_on_two_new_addresses_is_listed(tmp_path):
    old = _tpu("TPU9", blocks=[(X, [])], entries=[(0, 0)])
    new = _tpu("TPU6", blocks=[(X, []), (X, [])], entries=[(0, 0), (1, 0)])
    (tmp_path / "O.TPL").write_bytes(old)
    (tmp_path / "N.TPL").write_bytes(new)
    (tmp_path / "n.csv").write_text("address,name,unit,source\n0000:0000,Foo,System,exact\n")
    (tmp_path / "h.csv").write_text("index,name,evidence,reviewer\n")
    out, rep = tmp_path / "o.csv", tmp_path / "r.md"
    r = _run("--tpl-new", tmp_path / "N.TPL", "--tpl-old", tmp_path / "O.TPL", "--names-old",
             tmp_path / "n.csv", "--hand", tmp_path / "h.csv", "--out", out, "--report", rep)
    assert r.returncode == 0, r.stderr
    assert "- Foo: 0000:0000, 0000:0010" in rep.read_text()


def test_cli_thunk_hand_row_and_cross_twin(tmp_path):
    # thunks 1 and 2 call X (3) and Y (4); both are masked twins of both old thunks
    rec = lambda e, size: [(0x10, e * size, 0, 1)]
    old = _tpu("TPU9", blocks=[(T, rec(3, 8)), (T, rec(4, 8)), (X, []), (Y, [])],
               entries=[(0, 0), (1, 0), (2, 0), (3, 0)])
    new = _tpu("TPU6", blocks=[(T, rec(3, 4)), (T, rec(4, 4)), (X, []), (Y, [])],
               entries=[(0, 0), (1, 0), (2, 0), (3, 0)])
    (tmp_path / "O.TPL").write_bytes(old)
    (tmp_path / "N.TPL").write_bytes(new)
    (tmp_path / "n.csv").write_text("address,name,unit,source\n0000:0000,RCmp,System,hand\n"
                                    "0000:0004,RFloat,System,hand\n0000:0008,A,System,exact\n")
    out, rep = tmp_path / "o.csv", tmp_path / "r.md"

    def run(body):
        (tmp_path / "h.csv").write_text("index,name,evidence,reviewer\n" + body)
        return _run("--tpl-new", tmp_path / "N.TPL", "--tpl-old", tmp_path / "O.TPL",
                    "--names-old", tmp_path / "n.csv", "--hand", tmp_path / "h.csv",
                    "--out", out, "--report", rep)
    r = run("1,RCmp,e,controller+review\n")
    assert r.returncode == 0, r.stderr
    assert out.read_text().splitlines()[1:] == ["0000:0000,RCmp,System,hand",
                                                "0000:0008,A,System,carried"]
    assert "candidates=2" in _last(r)
    text = rep.read_text()
    assert "| 1 | 0000:0000 | RCmp | 1 | hand | thunk |" in text
    assert "- call target: new 1 -> entry 3 (A); old 1 RCmp -> entry 3 (A)" in text
    assert "| 1 | 0000:0000 | RCmp | 1 | hand (RCmp) | " in text
    assert "| 2 | 0000:0004 | RFloat | 1 | hand (RCmp); cross twin | " in text
    r = run("1,RFloat,e,controller+review\n")
    assert r.returncode == 1 and "'RCmp'" in r.stderr


def test_cli_unwritable_report_exits_1_and_writes_nothing(tmp_path):
    args, out, rep = _fixture(tmp_path, "")
    args[args.index("--report") + 1] = tmp_path / "no-such-dir" / "rep.md"
    r = _run(*args)
    assert r.returncode == 1 and "Traceback" not in r.stderr
    assert not out.exists()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["NEW.TPL", "OLD.TPL", "hand.csv",
                                                          "names-old.csv"]


def test_cli_out_and_report_same_path_is_usage_error(tmp_path):
    args, out, _ = _fixture(tmp_path, "")
    args[args.index("--report") + 1] = tmp_path / "sub" / ".." / "out.csv"
    (tmp_path / "sub").mkdir()
    r = _run(*args)
    assert r.returncode == 2 and "same path" in r.stderr and "Traceback" not in r.stderr
    assert not out.exists()


@pytest.mark.parametrize("which", ["--out", "--report"])
def test_cli_output_that_is_a_directory_is_usage_error(tmp_path, which):
    args, out, rep = _fixture(tmp_path, "")
    d = tmp_path / "adir"
    d.mkdir()
    args[args.index(which) + 1] = d
    r = _run(*args)
    assert r.returncode == 2 and "directory" in r.stderr and "Traceback" not in r.stderr
    assert not out.exists() and not rep.exists() and list(d.iterdir()) == []


def test_cli_help_and_usage():
    r = _run("--help")
    assert r.returncode == 0 and "tpxmatch" in r.stdout
    assert _run().returncode == 2


# --- real ---------------------------------------------------------------------------------

@pytest.mark.skipif(not (TPL90.exists() and TPL91.exists()), reason="Borland input absent")
def test_real_control_1991_agrees_with_carry(tmp_path):
    """1991 against 1990: every row tpxmatch writes has the address and name of a row of the
    committed step-1 carry (reports/names-60-1991.csv)."""
    hand = tmp_path / "h.csv"
    hand.write_text("index,name,evidence,reviewer\n")
    out, rep = tmp_path / "x91.csv", tmp_path / "x91.md"
    r = _run("--tpl-new", TPL91, "--tpl-old", TPL90, "--names-old", NAMES90, "--hand", hand,
             "--out", out, "--report", rep)
    assert r.returncode == 0, r.stderr
    ref = {(x.address, x.name) for x in read_names(NAMES91)}
    rows = read_names(out)
    assert rows and all((x.address, x.name) in ref for x in rows)
    # 145 carried before the UNDECODED GATE (final review); the gate holds back every pair
    # with an undecoded record (41 entries here) and, through the call-target clause, 13 of
    # their callers. Step 1's own carry is tpcarry, not this; the control checks agreement.
    assert "TPXMATCH carried=100 rows=100 " in _last(r)
    per_entry = rep.read_text().split("## Per entry", 1)[1]
    unmatched = {int(c[0]) for c in (line.strip("|").split("|") for line in
                                     per_entry.splitlines() if line.startswith("| "))
                 if c[0].strip().isdigit() and c[2].strip() == "unmatched"}
    assert {1, 16, 52, 114, 115, 132, 133, 134, 155, 156, 159, 160} <= unmatched
    assert unmatched == {1, 16, 25, 26, 27, 36, 37, 39, 48, 49, 50, 52, 53, 54, 55, 56, 57, 59,
                         60, 61, 62, 63, 64, 66, 68, 69, 72, 74, 75, 76, 77, 78, 82, 84, 85, 88,
                         89, 91, 94, 95, 102, 104, 105, 114, 115, 119, 120, 132, 133, 134, 135,
                         151, 153, 154, 155, 156, 157, 158, 159, 160}


@pytest.mark.skipif(not (TPL55.exists() and TPL90.exists()), reason="Borland input absent")
def test_committed_55_names_are_fresh(tmp_path, hand=None):
    """reports/names-55.csv and reports/xmatch-55.md are what tpxmatch makes from the committed
    inputs today (round 3: with the reviewed 6.0 (1990) and 5.5 rtlsrc rows). `hand` overrides the hand file (the mutation check)."""
    out, rep = tmp_path / "names.csv", tmp_path / "xmatch.md"
    rel = [str(x.relative_to(ROOT)) for x in (TPL55, TPL90, NAMES90, HAND55, SRC90, SRC55)]
    r = _run("--tpl-new", rel[0], "--tpl-old", rel[1], "--names-old", rel[2],
             "--hand", str(hand) if hand else rel[3], "--rtlsrc-old", rel[4],
             "--rtlsrc-new", rel[5], "--out", out, "--report", rep, cwd=ROOT)
    assert r.returncode == 0, r.stdout + r.stderr
    assert out.read_bytes() == NAMES55.read_bytes(), "names-55.csv is stale: rerun tpxmatch"
    assert rep.read_bytes() == REPORT55.read_bytes(), "xmatch-55.md is stale: rerun tpxmatch"


# --- --rtlsrc-old / --rtlsrc-new (round 3) -------------------------------------------------

SRC_HDR = "unit,unit_len,address,name,kind,where,evidence,reviewer\n"


def _src(tmp_path, fname, rows, unit_len="30"):
    """An inputs/rtl-names-<slug>.csv: rows = (address, name, reviewer); the fixture's units
    are three 16-byte blocks (unit_len 0x30)."""
    p = tmp_path / fname
    p.write_text(SRC_HDR + "".join(f"System,{unit_len},{a},{n},internal,MAIN.ASM:{i + 1},"
                                   f"clean,{rv}\n" for i, (a, n, rv) in enumerate(rows)))
    return p


def test_xmatch_rtlsrc_old_names_entry_rows_only(tmp_path):
    """A reviewed old rtlsrc row at an old entry's full-link address names that entry (new 3,
    which matched only unnamed old 4 at 0000:0020, is carried, source `carried`); a row at a
    non-entry address and a pending row at an entry name nothing."""
    args, out, rep = _fixture(tmp_path, "")
    old = _src(tmp_path, "src-old.csv", [("0000:0004", "Mid", "controller+review"),
                                         ("0000:0020", "Four", "controller+review")])
    r = _run(*args, "--rtlsrc-old", old)
    assert r.returncode == 0, r.stderr
    assert out.read_text().splitlines()[1:] == ["0000:0010,Four,System,carried",
                                                "0000:0020,Three,System,carried"]
    assert _last(r).startswith("TPXMATCH carried=2 rows=2 ")
    assert "Mid" not in out.read_text() and "Mid" not in rep.read_text()
    assert f"`{old}`" in rep.read_text()  # the report names its inputs
    old2 = _src(tmp_path, "src-old2.csv", [("0000:0020", "Four", "pending")])
    r = _run(*args, "--rtlsrc-old", old2)
    assert r.returncode == 0, r.stderr
    assert out.read_text().splitlines()[1:] == ["0000:0020,Three,System,carried"]
    # without the option the result is the old one
    r = _run(*args)
    assert r.returncode == 0 and _last(r).startswith("TPXMATCH carried=1 rows=1 ")


def test_xmatch_rtlsrc_old_checks_its_rows(tmp_path):
    """An old rtlsrc row naming an entry --names-old names otherwise, or a file for another
    unit (unit_len), is an error (exit 1, nothing written); the same name is fine."""
    args, out, rep = _fixture(tmp_path, "")
    same = _src(tmp_path, "same.csv", [("0000:0010", "Three", "controller+review")])
    assert _run(*args, "--rtlsrc-old", same).returncode == 0
    out.unlink()
    rep.unlink()
    for f, needle in ((_src(tmp_path, "other.csv", [("0000:0010", "Drei", "controller+review")]),
                       "Drei"),
                      (_src(tmp_path, "len.csv", [("0000:0020", "Four", "controller+review")],
                            unit_len="31"), "unit_len")):
        r = _run(*args, "--rtlsrc-old", f)
        assert r.returncode == 1 and needle in r.stderr and "Traceback" not in r.stderr, r.stderr
        assert not out.exists() and not rep.exists()


def test_xmatch_rtlsrc_conflict_with_55_row_is_error(tmp_path):
    """A written row on an address a reviewed --rtlsrc-new row names with another name, or a
    written name a reviewed new row puts at another address, is an error (exit 1, nothing
    written). The same name at the same address, a pending row, or a row at an address
    nothing is written for, is fine."""
    args, out, rep = _fixture(tmp_path, "")
    old = _src(tmp_path, "src-old.csv", [("0000:0020", "Four", "controller+review")])
    for rows in ([("0000:0010", "Four", "controller+review")],
                 [("0000:0010", "Vier", "pending")],
                 [("0000:0004", "Inner", "controller+review")]):
        new = _src(tmp_path, "src-new.csv", rows)
        r = _run(*args, "--rtlsrc-old", old, "--rtlsrc-new", new)
        assert r.returncode == 0, (rows, r.stderr)
        out.unlink()
        rep.unlink()
        new.unlink()
    for rows, needle in (([("0000:0010", "Vier", "controller+review")], "Vier"),
                         ([("0000:0020", "Drei", "controller+review")], "Drei"),
                         ([("0000:0008", "Four", "controller+review")], "0000:0008")):
        new = _src(tmp_path, "src-new.csv", rows)
        r = _run(*args, "--rtlsrc-old", old, "--rtlsrc-new", new)
        assert r.returncode == 1 and needle in r.stderr and "Traceback" not in r.stderr, \
            (rows, r.stderr)
        assert not out.exists() and not rep.exists()
        new.unlink()


# --- TP 5.0: 5.5 as the reference, 6.0 (1990) as a check-only reference ------------------

TPL50 = ROOT / "local" / "tp" / "50" / "TURBO.TPL"
HAND50 = ROOT / "inputs" / "hand-names-50.csv"
NAMES50 = ROOT / "reports" / "names-50.csv"
REPORT50 = ROOT / "reports" / "xmatch-50.md"


def test_xmatch_50_from_55_reproduces_55_run(tmp_path):
    """The 5.5 run from 6.0 (no check reference, no --names-old-carried) is unchanged: the
    committed names-55.csv and xmatch-55.md come out byte-identical."""
    if not (TPL55.exists() and TPL90.exists()):
        pytest.skip("Borland input absent")
    test_committed_55_names_are_fresh(tmp_path)


def _check_fixture(tmp_path, primary, check, hand=""):
    """new = old = check = one block X (entry 1) and one block Y (entry 2), all TPU9. primary
    and check: the names CSV bodies of the reference and the check reference."""
    unit = _tpu("TPU9", blocks=[(X, []), (Y, [])], entries=[(0, 0), (1, 0)])
    for f in ("N.TPL", "O.TPL", "C.TPL"):
        (tmp_path / f).write_bytes(unit)
    hdr = "address,name,unit,source\n"
    (tmp_path / "o.csv").write_text(hdr + primary)
    (tmp_path / "c.csv").write_text(hdr + check)
    (tmp_path / "h.csv").write_text("index,name,evidence,reviewer\n" + hand)
    out, rep = tmp_path / "out.csv", tmp_path / "rep.md"
    return ["--tpl-new", tmp_path / "N.TPL", "--tpl-old", tmp_path / "O.TPL",
            "--names-old", tmp_path / "o.csv", "--hand", tmp_path / "h.csv",
            "--check-tpl", tmp_path / "C.TPL", "--check-names", tmp_path / "c.csv",
            "--out", out, "--report", rep], out, rep


def test_xmatch_check_ref_disagreement_unnamed(tmp_path):
    """Ruling 1: an entry the reference and the check reference name differently stays
    unnamed and is listed; an agreeing one is named; a check-only name names nothing."""
    args, out, rep = _check_fixture(
        tmp_path, "0000:0000,Foo,System,exact\n0000:0010,Same,System,exact\n",
        "0000:0000,Bar,System,exact\n0000:0010,Same,System,exact\n")
    r = _run(*args)
    assert r.returncode == 0, r.stderr
    assert out.read_text().splitlines()[1:] == ["0000:0010,Same,System,carried"]
    assert _last(r).endswith(" check-disagree=1 check-only=0")
    text = rep.read_text()
    assert "## Check reference" in text
    assert "| 1 | 0000:0000 | Foo | carried | Bar |" in text
    assert "| 1 | 0000:0000 | check-disagree |" in text


def test_xmatch_check_only_name_names_nothing(tmp_path):
    args, out, rep = _check_fixture(tmp_path, "0000:0010,Same,System,exact\n",
                                    "0000:0000,Bar,System,exact\n0000:0010,Same,System,exact\n")
    r = _run(*args)
    assert r.returncode == 0, r.stderr
    assert out.read_text().splitlines()[1:] == ["0000:0010,Same,System,carried"]
    assert _last(r).endswith(" check-disagree=0 check-only=1")
    assert "| 1 | 0000:0000 | Bar |" in rep.read_text()


def test_xmatch_check_options_go_together(tmp_path):
    args, out, rep = _check_fixture(tmp_path, "", "")
    i = args.index("--check-names")
    r = _run(*(args[:i] + args[i + 2:]))
    assert r.returncode == 2 and "--check-tpl" in r.stderr


def test_xmatch_names_old_carried_needs_the_flag(tmp_path):
    """A reference that was itself named by tpxmatch (source `carried`, e.g. 5.5 for 5.0) is
    accepted only with --names-old-carried; without it the old rule still refuses it."""
    unit = _tpu("TPU9", blocks=[(X, [])], entries=[(0, 0)])
    (tmp_path / "N.TPL").write_bytes(unit)
    (tmp_path / "O.TPL").write_bytes(unit)
    (tmp_path / "o.csv").write_text("address,name,unit,source\n0000:0000,Foo,System,carried\n")
    (tmp_path / "h.csv").write_text("index,name,evidence,reviewer\n")
    base = ["--tpl-new", tmp_path / "N.TPL", "--tpl-old", tmp_path / "O.TPL", "--names-old",
            tmp_path / "o.csv", "--hand", tmp_path / "h.csv", "--out", tmp_path / "out.csv",
            "--report", tmp_path / "rep.md"]
    r = _run(*base)
    assert r.returncode == 1 and "carried" in r.stderr
    r = _run(*base, "--names-old-carried")
    assert r.returncode == 0, r.stderr
    assert (tmp_path / "out.csv").read_text().splitlines()[1:] == ["0000:0000,Foo,System,carried"]


def test_entry_ref_tpu5_scaled_by_record_size_is_matched():
    """TPU5 entry records are 4 bytes, like TPU6: ref 8 names entry 2."""
    old = _unit([X, Y], [(0, 0), (1, 0)], {0: [_call(2)]})
    new = _unit([X, Y], [(0, 0), (1, 0)], {0: [Reloc(0x10, 8, 0, 2)]}, sig="TPU5")
    pairs, _ = xmatch.match(new, old)
    assert pairs == {1: frozenset({1}), 2: frozenset({2})}


@pytest.mark.skipif(not (TPL50.exists() and TPL55.exists() and TPL90.exists()),
                    reason="Borland input absent")
def test_committed_50_names_are_fresh(tmp_path, hand=None):
    """reports/names-50.csv and reports/xmatch-50.md are what tpxmatch makes today: 5.0 from
    5.5 (names-55.csv, a carried reference), checked against 6.0 (10-23-1990), and agreeing
    with the reviewed 5.0 RTL-source rows (--rtlsrc-new)."""
    out, rep = tmp_path / "names.csv", tmp_path / "xmatch.md"
    rel = [str(x.relative_to(ROOT)) for x in (TPL50, TPL55, NAMES55, HAND50, SRC55, TPL90,
                                               NAMES90, SRC90, SRC50)]
    r = _run("--tpl-new", rel[0], "--tpl-old", rel[1], "--names-old", rel[2],
             "--names-old-carried", "--hand", str(hand) if hand else rel[3],
             "--rtlsrc-old", rel[4], "--rtlsrc-new", rel[8], "--check-tpl", rel[5],
             "--check-names", rel[6], "--check-rtlsrc", rel[7], "--out", out, "--report", rep,
             cwd=ROOT)
    assert r.returncode == 0, r.stdout + r.stderr
    assert out.read_bytes() == NAMES50.read_bytes(), "names-50.csv is stale: rerun tpxmatch"
    assert rep.read_bytes() == REPORT50.read_bytes(), "xmatch-50.md is stale: rerun tpxmatch"



def test_xmatch_reviewed_hand_row_differing_from_check_candidate_is_unnamed(tmp_path):
    """Controller ruling (Tasks 2-3 review): a reviewed hand row stays unnamed and is listed
    when the check reference names the entry otherwise, by a carry or by a hand candidate.
    _fixture: new 2 is a hand candidate (Two) of the reference; with the check reference's
    names giving old 2 the name Deux, it is the check's hand candidate Deux."""
    args, out, rep = _fixture(tmp_path, "2,Two,e,controller+review\n")
    chk = tmp_path / "names-chk.csv"
    chk.write_text("address,name,unit,source\n0000:0000,One,System,exact\n"
                   "0000:0008,Deux,System,same-slot\n0000:0010,Three,System,hand\n")
    i = args.index("--tpl-old")
    r = _run(*args, "--check-tpl", args[i + 1], "--check-names", chk)
    assert r.returncode == 0, r.stderr
    assert out.read_text().splitlines()[1:] == ["0000:0020,Three,System,carried"]
    assert _last(r).endswith(" check-disagree=1 check-only=0")
    text = rep.read_text()
    assert "| 2 | 0000:0008 | Two | hand | Deux (hand candidate) |" in text
    assert "| 2 | 0000:0008 | check-disagree |" in text


def test_xmatch_reviewed_hand_row_agreeing_with_check_candidate_is_named(tmp_path):
    args, out, rep = _fixture(tmp_path, "2,Two,e,controller+review\n")
    i = args.index("--tpl-old")
    r = _run(*args, "--check-tpl", args[i + 1], "--check-names", args[i + 3])
    assert r.returncode == 0, r.stderr
    assert "0000:0008,Two,System,hand" in out.read_text()
    assert _last(r).endswith(" check-disagree=0 check-only=0")
