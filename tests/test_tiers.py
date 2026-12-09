import subprocess
import sys
from pathlib import Path

import pytest

from tpfidb.tiers import (AlignError, read_entries, Call, SlotEvidence, TierRow, align_calls,
                          assign_tiers, cross_index_hash_pairs, exact_indices, extents,
                          full_link_addresses, unmasked_bytes,
                          merge_evidence, name_rows, read_calls, read_hand,
                          read_hand_rows, hand_names, HAND_HEADER, REVIEWERS)
from tpfidb.tpu import Block, Entry, SystemUnit

ROOT = Path(__file__).parent.parent
SCRIPT = ROOT / "scripts" / "tptiers"
B60, B70 = ROOT / "local" / "build" / "60-1990", ROOT / "local" / "build" / "70"
OVL60, OVL70 = B60 / "OVERLAP", B70 / "OVERLAP"
TPL60, TPL70 = ROOT / "local" / "tp" / "60-1990" / "TURBO.TPL", ROOT / "local" / "tp" / "70" / "TURBO.TPL"
SYSPAS = ROOT / "local" / "round1" / "rtl00" / "SYSTEM.PAS"
REAL = [OVL60 / "FARCALLS.csv", OVL70 / "FARCALLS.csv", OVL60 / "FIDHASH.csv",
        OVL70 / "FIDHASH.csv", TPL60, TPL70, SYSPAS]

NAMES7 = {k: f"R{k}" for k in range(1, 155)}  # made-up names for 7.x entries 1..154


def _tiers(entries6, **kw):
    args = dict(exact=set(), hashes6={}, hashes7={}, names7=NAMES7, evidence={}, hand={})
    args.update(kw)
    return {t.index: t for t in assign_tiers(entries6, **args)}


# --- assign_tiers ---------------------------------------------------------------------------

def test_reused_index_never_same_slot():
    t = _tiers({9: "2000:0010"}, evidence={9: SlotEvidence(agree=5, disagree=1)})
    assert t[9].tier == "reused" and t[9].name == ""


def test_same_slot_needs_agree_and_no_disagree():
    t = _tiers({7: "2000:0000"}, evidence={7: SlotEvidence(agree=1, disagree=0)})
    assert t[7] == TierRow(7, "2000:0000", "R7", "same-slot")


def test_unverified_without_calls():
    t = _tiers({7: "2000:0000", 8: "2000:0004"}, evidence={8: SlotEvidence(0, 0)})
    assert t[7].tier == "unverified" and t[7].name == ""
    assert t[8].tier == "unverified"


def test_exact_beats_same_code():
    t = _tiers({5: "2000:0000"}, exact={5}, hashes6={5: frozenset({"aa"})},
               hashes7={5: frozenset({"aa"})})
    assert t[5] == TierRow(5, "2000:0000", "R5", "exact")


def test_same_code_from_full_hash():
    t = _tiers({5: "2000:0000"}, hashes6={5: frozenset({"aa", "bb"})},
               hashes7={5: frozenset({"bb"})}, evidence={5: SlotEvidence(0, 3)})
    assert t[5].tier == "same-code" and t[5].name == "R5"


def test_same_code_needs_a_unique_7x_match():
    # 103/104 share a full hash in 7.x: the 6.0 hash matches two 7.x indices, so no name.
    h6 = {103: frozenset({"dd"}), 105: frozenset({"ee"})}
    h7 = {103: frozenset({"dd"}), 104: frozenset({"dd"}), 105: frozenset({"ee"})}
    t = _tiers({103: "2000:0000", 105: "2000:0010"}, hashes6=h6, hashes7=h7)
    assert t[103].tier == "unverified" and t[105].tier == "same-code"


def test_hand_overrides():
    t = _tiers({9: "2000:0010", 160: "2000:0100"}, exact={9}, hand={9: "Foo", 160: "Bar"})
    assert t[9] == TierRow(9, "2000:0010", "Foo", "hand")
    assert t[160] == TierRow(160, "2000:0100", "Bar", "hand")


def test_same_code_conflict_gets_no_name():
    # 6.0 entry 20 carries two hashes (union over probes): "aa" is owned by 7.x 20 alone, but
    # "bb" is owned by 7.x 21 alone. A conflict: not same-code, and no fall-through to
    # same-slot even with agreeing call sites.
    h6 = {20: frozenset({"aa", "bb"})}
    h7 = {20: frozenset({"aa"}), 21: frozenset({"bb"})}
    t = _tiers({20: "2000:0000"}, hashes6=h6, hashes7=h7,
               evidence={20: SlotEvidence(agree=3, disagree=0)})
    assert t[20].tier == "unverified" and t[20].name == ""


def test_same_code_shared_hash_is_no_conflict():
    # "bb" is owned by 7.x 20 AND 21 (not uniquely by another index): no conflict, and "aa"
    # still names 20 same-code.
    h6 = {20: frozenset({"aa", "bb"})}
    h7 = {20: frozenset({"aa", "bb"}), 21: frozenset({"bb"})}
    t = _tiers({20: "2000:0000"}, hashes6=h6, hashes7=h7)
    assert t[20] == TierRow(20, "2000:0000", "R20", "same-code")


def test_same_hash_different_index_not_named():
    h6, h7 = {20: frozenset({"cc"})}, {21: frozenset({"cc"})}
    t = _tiers({20: "2000:0000"}, hashes6=h6, hashes7=h7)
    assert t[20].tier == "unverified" and t[20].name == ""
    assert cross_index_hash_pairs(h6, h7) == [(20, 21, "cc")]


def test_unnamed_past_externals_even_if_exact():
    t = _tiers({155: "2000:0000", 160: "2000:0010"}, exact={155},
               evidence={160: SlotEvidence(3, 0)})
    assert t[155].tier == "unnamed" and t[160].tier == "unnamed"


def test_name_rows_one_per_address_lowest_index():
    rows, dropped = name_rows([TierRow(3, "2000:0000", "A", "exact"),
                               TierRow(2, "2000:0000", "B", "same-slot"),
                               TierRow(4, "2000:0010", "", "reused")])
    assert [(r.address, r.name, r.unit, r.source) for r in rows] == [
        ("2000:0000", "B", "System", "same-slot")]
    assert dropped == [(3, "A", "B")]


# --- align_calls ----------------------------------------------------------------------------

E6 = {5: "2000:0000", 9: "2000:0010", 10: "2000:0020", 40: "2000:0030", 51: "2000:0040"}
E7 = {5: "3000:0000", 9: "3000:0010", 10: "3000:0020", 40: "3000:0030", 51: "3000:0040"}


def _calls(seg, procs, entries):
    out = []
    for p, idx in enumerate(procs):
        caller = f"{seg}:{p * 0x10:04x}"
        if not idx:
            out.append(Call(caller, None, None))
        for s, k in enumerate(idx):
            out.append(Call(caller, s, int(entries[k].split(":")[0], 16) * 16
                            + int(entries[k].split(":")[1], 16)))
    return out


def test_align_equal_calls_agree():
    ev = align_calls(_calls("1000", [[5, 40], [51]], E6), _calls("1000", [[5, 40], [51]], E7),
                     E6, E7)
    assert ev == {5: SlotEvidence(1, 0), 40: SlotEvidence(1, 0), 51: SlotEvidence(1, 0)}


def test_align_equal_length_replace_charges_6x_side_only():
    conflicts = []
    ev = align_calls(_calls("1000", [[51, 40, 9, 10, 40, 51]], E6),
                     _calls("1000", [[51, 40, 5, 10, 40, 51]], E7), E6, E7, conflicts=conflicts)
    assert ev[9] == SlotEvidence(0, 1) and 5 not in ev
    assert ev[51] == SlotEvidence(2, 0) and ev[40] == SlotEvidence(2, 0)
    assert conflicts == [("1000:0000", "1000:0000", (9,), (5,), "paired")]


def test_align_unequal_length_replace_is_ambiguous():
    # PROBE87's shape: 6.0 [51] against 7.x [109 108] is a delete beside an insert that
    # difflib merges; it pairs nothing positionally, so it counts neither agree nor disagree.
    e6 = {**E6, 108: "2000:0050", 109: "2000:0060"}
    e7 = {**E7, 108: "3000:0050", 109: "3000:0060"}
    conflicts = []
    ev = align_calls(_calls("1000", [[5, 40, 51]], e6), _calls("1000", [[5, 40, 109, 108]], e7),
                     e6, e7, conflicts=conflicts)
    assert ev == {5: SlotEvidence(1, 0), 40: SlotEvidence(1, 0)}
    assert conflicts == [("1000:0000", "1000:0000", (51,), (109, 108), "ambiguous")]
    ev = align_calls(_calls("1000", [[5, 40, 9, 10, 5, 40]], E6),
                     _calls("1000", [[5, 40, 51, 5, 40]], E7), E6, E7)
    assert ev == {5: SlotEvidence(2, 0), 40: SlotEvidence(2, 0)}


def test_align_asymmetry_7x_replacement_says_nothing_about_6x_index():
    # 6.0 calls 51 where 7.x calls 5: only 51 is charged. 5 keeps its agree and becomes
    # same-slot; swapping the builds' roles charges 5 instead.
    ev = align_calls(_calls("1000", [[5, 40, 51]], E6), _calls("1000", [[5, 40, 5]], E7), E6, E7)
    assert ev == {5: SlotEvidence(1, 0), 40: SlotEvidence(1, 0), 51: SlotEvidence(0, 1)}
    t = _tiers({5: "2000:0000", 51: "2000:0040"}, evidence=ev)
    assert t[5].tier == "same-slot" and t[51].tier == "reused"
    ev = align_calls(_calls("1000", [[5, 40, 5]], E6), _calls("1000", [[5, 40, 51]], E7), E6, E7)
    assert ev == {5: SlotEvidence(1, 1), 40: SlotEvidence(1, 0)}


def test_align_insert_is_not_disagreement():
    ev = align_calls(_calls("1000", [[51, 5, 5, 51]], E6), _calls("1000", [[51, 5, 40, 5, 51]], E7),
                     E6, E7)
    assert ev == {51: SlotEvidence(2, 0), 5: SlotEvidence(2, 0)}  # two runs of 2 around it
    ev = align_calls(_calls("1000", [[51, 51]], E6), _calls("1000", [[51, 40, 51]], E7), E6, E7)
    assert ev == {}  # each equal block is one call next to the insert: no evidence


def test_align_lone_match_next_to_indel_is_not_agree():
    # The reviewer's case: 6.0 [9, 10] against 7.x [5, 9]. LCS matches the single 9 between
    # a delete and an insert; that is no evidence that 9 means the same in both versions.
    classes = {}
    ev = align_calls(_calls("1000", [[9, 10]], E6), _calls("1000", [[5, 9]], E7), E6, E7,
                     classes=classes)
    assert ev == {}
    assert classes == {9: {"dropped": 1}}
    t = _tiers({9: "2000:0010"}, evidence=ev)
    assert t[9].tier == "unverified"


def test_align_lone_match_with_boundaries_both_sides_counts():
    classes = {}
    ev = align_calls(_calls("1000", [[9], [5, 40]], E6), _calls("1000", [[9], [5, 40]], E7),
                     E6, E7, classes=classes)
    assert ev == {9: SlotEvidence(1, 0), 5: SlotEvidence(1, 0), 40: SlotEvidence(1, 0)}
    assert classes == {9: {"lone": 1}, 5: {"run": 1}, 40: {"run": 1}}


def test_align_keeps_zero_call_procedures_in_step():
    # 7.x inlines proc 1's only call; without its empty row proc 2 would pair with nothing.
    ev = align_calls(_calls("1000", [[5], [9], [40]], E6), _calls("1000", [[5], [], [40]], E7),
                     E6, E7)
    assert ev == {5: SlotEvidence(1, 0), 40: SlotEvidence(1, 0)}


def test_align_procedure_count_mismatch_raises():
    with pytest.raises(AlignError, match="procedures"):
        align_calls(_calls("1000", [[5], [40]], E6), _calls("1000", [[5]], E7), E6, E7)


def test_align_drop7_removes_7x_only_calls_before_aligning():
    ev = align_calls(_calls("1000", [[51, 40]], E6), _calls("1000", [[51, 9, 40]], E7), E6, E7,
                     drop7=frozenset({9}))
    assert ev == {51: SlotEvidence(1, 0), 40: SlotEvidence(1, 0)}


def test_align_long_sequences_not_autojunked():
    seq6 = [51, 40] * 150 + [9]
    seq7 = [51, 40] * 150 + [10]
    ev = align_calls(_calls("1000", [seq6], E6), _calls("1000", [seq7], E7), E6, E7)
    assert ev[51] == SlotEvidence(150, 0) and ev[40] == SlotEvidence(150, 0)


def test_align_aliased_target_takes_lowest_index():
    e6 = {**E6, 11: "2000:0010"}  # 11 aliases 9
    ev = align_calls(_calls("1000", [[9]], E6), _calls("1000", [[9]], E7), e6, E7)
    assert ev == {9: SlotEvidence(1, 0)}


def test_align_non_entry_target_reported():
    nonentry = []
    calls6 = [Call("1000:0000", 0, 0x20000 + 0x99)]
    ev = align_calls(calls6, [Call("1000:0000", None, None)], E6, E7, nonentry=nonentry)
    assert ev == {} and nonentry == [("6", "1000:0000", 0x20099)]


def test_merge_evidence_sums():
    assert merge_evidence([{5: SlotEvidence(1, 0)}, {5: SlotEvidence(2, 1), 9: SlotEvidence(0, 1)}]) \
        == {5: SlotEvidence(3, 1), 9: SlotEvidence(0, 1)}


def test_read_calls_keeps_empty_procedures(tmp_path):
    p = tmp_path / "c.csv"
    p.write_text("caller_entry,seq,target_linear\n1000:0000,0,2000a\n1000:0010,,\n")
    assert read_calls(p) == [Call("1000:0000", 0, 0x2000a), Call("1000:0010", None, None)]


# --- exact (TPU bytes, fixups masked) -------------------------------------------------------

def _unit(blocks, entries, fixups=None):
    fixups = fixups or {}
    return SystemUnit("TPU9", [Block(i, len(c), c, sorted(fixups.get(i, [])))
                               for i, c in enumerate(blocks)],
                      [Entry(k + 1, b, o) for k, (b, o) in enumerate(entries)])


def test_extents_run_to_next_greater_offset_or_block_end():
    u = _unit([bytes(10), bytes(4)], [(0, 0), (0, 0), (0, 6), (1, 0)])
    assert extents(u) == {1: (0, 0, 6), 2: (0, 0, 6), 3: (0, 6, 10), 4: (1, 0, 4)}


def test_exact_masks_fixups_and_needs_same_fixup_positions():
    a = bytes([0x55, 0x8B, 0xEC, 0x9A, 0x11, 0x22, 0x33, 0x44, 0x5D, 0xCB])
    b = bytes([0x55, 0x8B, 0xEC, 0x9A, 0x55, 0x66, 0x77, 0x88, 0x5D, 0xCB])
    f = [4, 5, 6, 7]
    u6 = _unit([a, a, a], [(0, 0), (1, 0), (2, 0)], {0: f, 1: f, 2: [4, 5]})
    u7 = _unit([b, b[:9] + b"\xc3", b], [(0, 0), (1, 0), (2, 0)], {0: f, 1: f, 2: f})
    # 1: equal outside fixups; 2: unmasked RETF/RET differs; 3: fixup positions differ
    assert exact_indices(u6, u7) == {1}


def test_exact_needs_four_compared_bytes():
    a = bytes([0x9A, 0x11, 0x22, 0x33, 0x44, 0xCB])           # 2 unmasked bytes
    b = bytes([0x55, 0x9A, 0x11, 0x22, 0x33, 0x44, 0x5D, 0xCB])  # 4 unmasked bytes
    u = _unit([a, b], [(0, 0), (1, 0)], {0: [1, 2, 3, 4], 1: [2, 3, 4, 5]})
    assert exact_indices(u, u) == {2}


def test_exact_needs_equal_length_and_both_indices():
    u6 = _unit([bytes([1, 2, 3]), bytes([7])], [(0, 0), (1, 0)])
    u7 = _unit([bytes([1, 2, 3, 4])], [(0, 0)])
    assert exact_indices(u6, u7) == set()


# --- hand file ------------------------------------------------------------------------------

def test_read_hand(tmp_path):
    p = tmp_path / "h.csv"
    p.write_text("index,name,evidence,reviewer\n9,Foo,does foo,controller+review\n")
    assert read_hand(p) == {9: "Foo"}
    p.write_text("idx,name\n9,X\n")
    with pytest.raises(ValueError, match="header"):
        read_hand(p)


def test_read_hand_pending_rows_are_not_names(tmp_path):
    # Only controller+review rows become hand names; pending rows are read (so a stray index
    # in them is still caught) but name nothing.
    p = tmp_path / "h.csv"
    p.write_text("index,name,evidence,reviewer\n9,Foo,e,controller+review\n"
                 "155,Bar,e,pending\n")
    assert read_hand(p) == {9: "Foo"}
    rows = read_hand_rows(p)
    assert {k: (r.name, r.reviewer) for k, r in rows.items()} == {
        9: ("Foo", "controller+review"), 155: ("Bar", "pending")}
    assert hand_names(rows) == {9: "Foo"}  # the filter tptiers applies


@pytest.mark.parametrize("reviewer", ["", "  ", "controller", "me"])
def test_read_hand_rejects_reviewer(tmp_path, reviewer):
    p = tmp_path / "h.csv"
    p.write_text(f"index,name,evidence,reviewer\n9,Foo,e,{reviewer}\n")
    with pytest.raises(ValueError, match="reviewer"):
        read_hand_rows(p)


@pytest.mark.parametrize("row", ["9,,e,pending", "9,Foo,,pending", "x,Foo,e,pending",
                                 "9,Foo,e"])
def test_read_hand_rejects_empty_or_short(tmp_path, row):
    p = tmp_path / "h.csv"
    p.write_text(f"index,name,evidence,reviewer\n{row}\n")
    with pytest.raises(ValueError):
        read_hand_rows(p)


HAND60 = ROOT / "inputs" / "hand-names-60.csv"


def test_hand_file_schema():
    """inputs/hand-names-60.csv: exact header, unique indices, no empty cell, a reviewer from
    REVIEWERS in every row (pending until the controller's review)."""
    import csv
    with open(HAND60, newline="") as f:
        rows = list(csv.reader(f))
    assert rows[0] == HAND_HEADER
    body = rows[1:]
    assert body, "no rows"
    for r in body:
        assert len(r) == 4 and all(c.strip() for c in r), r
        assert r[3] in REVIEWERS, r
    idx = [int(r[0]) for r in body]
    assert len(idx) == len(set(idx))
    assert set(read_hand_rows(HAND60)) == set(idx)  # the reader accepts the file


# --- CLI ------------------------------------------------------------------------------------

def test_cli_help_and_usage():
    r = subprocess.run([str(SCRIPT), "--help"], capture_output=True, text=True)
    assert r.returncode == 0 and "tptiers" in r.stdout
    r = subprocess.run([str(SCRIPT)], capture_output=True, text=True)
    assert r.returncode == 2


# --- real: the OVERLAP pair -----------------------------------------------------------------

@pytest.mark.skipif(not all(p.exists() for p in REAL), reason="Borland input absent")
def test_real_overlap_pair(tmp_path):
    out, rep = tmp_path / "names.csv", tmp_path / "tiers.md"
    r = subprocess.run([str(SCRIPT), "--v6", str(B60), "--v7", str(B70), "--probes", "OVERLAP",
                        "--tpl6", str(TPL60), "--tpl7", str(TPL70), "--syspas", str(SYSPAS),
                        "--out", str(out), "--report", str(rep)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    tiers = {}
    for line in rep.read_text().splitlines():
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) >= 4 and cells[0].isdigit():
            tiers[int(cells[0])] = cells[3]
    assert tiers[9] in ("reused", "unverified") and tiers[10] in ("reused", "unverified")
    assert tiers[5] != "reused" and tiers[51] != "reused"  # LongMul, RangeCheck
    assert tiers[14] == "exact"  # SCopy: the overlap report's byte-identical anchor
    # The overlap report named 69 entries <= 137 by byte-identical GHIDRA bodies and 41 more
    # by call sites. Masked TPU extents (`exact`) absorb some of those 41 (thunks that differ
    # only in fixup bytes), so same-slot alone measures 33, not >= 41 as first planned; the
    # number of entries <= 137 named by the three evidence tiers must not fall below 110.
    named = [k for k, t in tiers.items() if k <= 137 and t in ("exact", "same-code", "same-slot")]
    assert len(named) >= 69 + 41


def test_full_link_addresses_lay_blocks_back_to_back():
    u = _unit([bytes(0x10), bytes(4), bytes(8)], [(0, 0), (2, 3), (0, 0), (1, 2)])
    u = SystemUnit(u.signature, u.blocks, u.entries + [Entry(5, None, 0xFFFF)])
    assert full_link_addresses(u) == {1: "0000:0000", 2: "0000:0017", 3: "0000:0000",
                                      4: "0000:0012"}


def test_unmasked_bytes_counts_compared_bytes():
    u = _unit([bytes(6)], [(0, 0)], {0: [1, 2]})
    assert unmasked_bytes(u, 1) == 4


def test_align_whole_program_ignores_procedure_boundaries():
    # Ghidra split one 6.0 procedure in two; whole-program alignment still lines calls up.
    calls6 = _calls("1000", [[5, 40], [51], [9]], E6)
    calls7 = _calls("1000", [[5, 40, 51], [10]], E7)
    with pytest.raises(AlignError):
        align_calls(calls6, calls7, E6, E7)
    ev = align_calls(calls6, calls7, E6, E7, whole=True)
    assert ev == {5: SlotEvidence(1, 0), 40: SlotEvidence(1, 0), 51: SlotEvidence(1, 0),
                  9: SlotEvidence(0, 1)}  # [9] vs [10]: equal length, 6.0 side charged


@pytest.mark.skipif(not all(p.exists() for p in REAL), reason="Borland input absent")
def test_real_hand_rows(tmp_path):
    hand, out, rep = tmp_path / "hand.csv", tmp_path / "names.csv", tmp_path / "tiers.md"
    base = [str(SCRIPT), "--v6", str(B60), "--v7", str(B70), "--probes", "OVERLAP",
            "--out", str(out), "--report", str(rep), "--hand", str(hand)]
    hand.write_text("index,name,evidence,reviewer\n9,Bar,e,controller+review\n"
                    "155,Foo,e,controller+review\n156,Pend,e,pending\n")
    r = subprocess.run(base, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert "hand=2" in r.stdout
    rows = out.read_text().splitlines()
    assert sum(",Bar,System,hand" in x for x in rows) == 1
    assert sum(",Foo,System,hand" in x for x in rows) == 1
    assert not any("Pend" in x for x in rows)  # pending: not a name until reviewed
    assert "pending review: 1" in rep.read_text()
    hand.write_text("index,name,evidence,reviewer\n999,Typo,e,pending\n")
    r = subprocess.run(base, capture_output=True, text=True)
    assert r.returncode == 1 and "999" in r.stderr
    r = subprocess.run(base[:-1] + [str(tmp_path / "absent.csv")], capture_output=True, text=True)
    assert r.returncode == 1


# --- exe_rows: full-link tier names -> one EXE's addresses ---------------------------------

from tpfidb.names import NameRow  # noqa: E402
from tpfidb.tiers import exe_rows  # noqa: E402

FULL = {1: "0000:0000", 2: "0000:0010", 3: "0000:0010", 4: "0000:0020", 5: "0000:0030"}


def test_exe_rows_maps_index_through_full_link_to_exe_address():
    tier = [NameRow("0000:0000", "InitTurbo", "System", "same-slot"),
            NameRow("0000:0020", "Foo", "System", "exact")]
    entries = {1: "107e:0000", 4: "107e:0100", 5: "107e:0200"}
    assert exe_rows(tier, FULL, entries) == [
        NameRow("107e:0000", "InitTurbo", "System", "same-slot"),
        NameRow("107e:0100", "Foo", "System", "exact")]  # 5 has no tier name: nothing


def test_exe_rows_aliases_give_one_row_per_exe_address():
    tier = [NameRow("0000:0010", "Two", "System", "hand")]
    entries = {2: "107e:0040", 3: "107e:0040"}
    assert exe_rows(tier, FULL, entries) == [NameRow("107e:0040", "Two", "System", "hand")]


def test_exe_rows_two_names_at_one_exe_address_raise():
    tier = [NameRow("0000:0000", "A", "System", "exact"),
            NameRow("0000:0020", "B", "System", "exact")]
    with pytest.raises(ValueError, match="107e:0040"):
        exe_rows(tier, FULL, {1: "107e:0040", 4: "107e:0040"})


def test_exe_rows_rejects_unknown_index_and_bad_rows():
    with pytest.raises(ValueError, match="index 9"):
        exe_rows([], FULL, {9: "107e:0000"})
    with pytest.raises(ValueError, match="0000:0004"):
        exe_rows([NameRow("0000:0004", "X", "System", "exact")], FULL, {})
    with pytest.raises(ValueError, match="tier"):
        exe_rows([NameRow("0000:0000", "X", "System", "tpmap")], FULL, {})
    with pytest.raises(ValueError, match="twice"):
        exe_rows([NameRow("0000:0000", "X", "System", "exact"),
                  NameRow("0000:0000", "Y", "System", "exact")], FULL, {})


@pytest.mark.skipif(not (TPL60.exists() and (B60 / "PROBE87" / "ENTRIES.csv").exists()),
                    reason="Borland input absent")
def test_real_exe_rows_probe87_names_noreturn_entries():
    from tpfidb import tpu
    from tpfidb.names import read_names
    unit = tpu.read_system_unit(TPL60.read_bytes())
    tier = read_names(ROOT / "reports" / "names-60-1990.csv")
    entries = read_entries(B60 / "PROBE87" / "ENTRIES.csv")
    rows = exe_rows(tier, full_link_addresses(unit), entries)
    assert rows and all(r.address.startswith("107e:") for r in rows)
    assert {r.source for r in rows} <= {"exact", "same-code", "same-slot", "hand"}
    by_name = {r.name: r.address for r in rows}
    assert by_name["HaltError"] == entries[2]


def test_exe_rows_accepts_carried():
    tier = [NameRow("0000:0000", "InitTurbo", "System", "carried"),
            NameRow("0000:0020", "Foo", "System", "hand")]
    assert exe_rows(tier, FULL, {1: "107e:0000", 4: "107e:0100"}) == [
        NameRow("107e:0000", "InitTurbo", "System", "carried"),
        NameRow("107e:0100", "Foo", "System", "hand")]
