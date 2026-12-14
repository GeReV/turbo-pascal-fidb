"""Scoring FID matches against ground truth (pure Python, no Ghidra)."""
import pytest

from tpfidb.names import NameRow
from tpfidb.validate import (
    MAX_WRONG_FRACTION, MIN_RECALL, MIN_SIZE_BYTES, MatchRow, read_matches, read_sizes, score,
    write_matches,
)

LIB = "OWFixture/1.0/default"
OTHER = "OWFixture/2.0/default"


def truth(n=10, unit="lib_a"):
    return [NameRow(f"1000:{i * 0x20:04x}", f"f{i}", unit, "tpmap") for i in range(n)]


def hit(row, libs=(LIB,), name=None):
    return MatchRow(row.address, name or f"{row.unit}.{row.name}", tuple(libs), ())


def sizes_for(rows, size=32):
    return {r.address: size for r in rows}


def test_bar_constants():
    assert (MAX_WRONG_FRACTION, MIN_RECALL, MIN_SIZE_BYTES) == (0.01, 0.80, 16)


def test_all_correct():
    t = truth()
    s = score(t, [hit(r) for r in t], sizes_for(t), LIB)
    assert (s.correct, s.wrong, s.missed, s.false_positive) == (10, 0, 0, 0)
    assert s.wrong_fraction == 0.0 and s.recall == 1.0 and s.passes is True


def test_one_wrong_in_ten_fails_bar():
    t = truth()
    m = [hit(r) for r in t[:9]] + [hit(t[9], name="lib_a.something_else")]
    s = score(t, m, sizes_for(t), LIB)
    assert (s.correct, s.wrong, s.missed) == (9, 1, 0)
    assert s.wrong_fraction == pytest.approx(0.10)
    assert s.passes is False


def test_poison_renamed_truth():
    t = truth()
    m = [hit(r) for r in t]
    poisoned = list(t)
    poisoned[3] = NameRow(t[3].address, "renamed", t[3].unit, t[3].source)
    s = score(poisoned, m, sizes_for(t), LIB)
    assert (s.correct, s.wrong) == (9, 1)
    assert s.passes is False


def test_zero_matches():
    t = truth()
    s = score(t, [], sizes_for(t), LIB)
    assert s.wrong_fraction is None
    assert s.recall == 0.0
    assert s.passes is False
    assert (s.correct, s.wrong, s.missed) == (0, 0, 10)


def test_no_truth_at_all():
    s = score([], [], {}, LIB)
    assert s.wrong_fraction is None and s.recall is None and s.passes is False


def test_small_functions_separate():
    t = truth()
    sizes = sizes_for(t)
    sizes[t[0].address] = MIN_SIZE_BYTES - 1   # an 8-byte-class function
    sizes[t[1].address] = 8
    # small one matched correctly, the other small one missed; the rest correct
    m = [hit(r) for r in t if r is not t[1]]
    s = score(t, m, sizes, LIB)
    assert (s.small_correct, s.small_wrong, s.small_missed) == (1, 0, 1)
    assert (s.correct, s.wrong, s.missed) == (8, 0, 0)
    assert s.recall == 1.0      # the small ones never enter recall
    assert s.passes is True


def test_size_boundary_is_inclusive_at_min():
    t = truth(2)
    sizes = {t[0].address: MIN_SIZE_BYTES, t[1].address: MIN_SIZE_BYTES - 1}
    s = score(t, [], sizes, LIB)
    assert (s.missed, s.small_missed) == (1, 1)


def test_small_wrong_not_in_wrong_fraction():
    t = truth()
    sizes = sizes_for(t)
    sizes[t[9].address] = 4
    m = [hit(r) for r in t[:9]] + [hit(t[9], name="lib_a.nope")]
    s = score(t, m, sizes, LIB)
    assert (s.wrong, s.small_wrong) == (0, 1)
    assert s.wrong_fraction == 0.0 and s.passes is True


def test_version_credit():
    t = truth(5)
    m = [
        hit(t[0], libs=(LIB,)),                  # single library, exact
        hit(t[1], libs=(OTHER, LIB)),            # true library among several: correct, not exact
        hit(t[2], libs=(OTHER,)),                # right name, true library absent: correct
        hit(t[3], libs=(LIB, OTHER, "X/1/y")),   # among three: correct, not exact
        hit(t[4], libs=(OTHER,), name="lib_a.f0"),  # wrong name from another library: wrong
    ]
    s = score(t, m, sizes_for(t), LIB)
    assert (s.correct, s.wrong, s.missed) == (4, 1, 0)
    assert s.correct_exact_version == 2


def test_right_name_from_another_library_is_correct_wrong_name_is_not():
    """A right name counts as correct whichever library supplied it; a wrong name stays wrong
    even when the true library is among the reported ones."""
    t = truth(2)
    m = [hit(t[0], libs=(OTHER,)), hit(t[1], libs=(LIB,), name="lib_a.f0")]
    s = score(t, m, sizes_for(t), LIB)
    assert (s.correct, s.wrong) == (1, 1)


def test_empty_matched_name_is_missed():
    t = truth(2)
    m = [MatchRow(t[0].address, "", (), ("lib_a.f0", "lib_b.g0")), hit(t[1])]
    s = score(t, m, sizes_for(t), LIB)
    assert (s.correct, s.wrong, s.missed) == (1, 0, 1)
    assert s.false_positive == 0


def test_false_positive_is_off_the_truth_equation():
    t = truth(10)
    own = NameRow("1000:0900", "held_twice", "held", "tpmap")
    sizes = sizes_for(t)
    sizes[own.address] = 40
    m = [hit(r) for r in t] + [MatchRow(own.address, "lib_a.f0", (LIB,), ())]
    s = score(t, m, sizes, LIB)
    assert s.correct + s.wrong + s.missed == 10
    assert s.false_positive == 1
    assert s.wrong_fraction == pytest.approx(1 / 11)
    assert s.passes is False


def test_small_false_positive_kept_apart():
    t = truth(10)
    sizes = sizes_for(t)
    sizes["1000:0900"] = 3
    m = [hit(r) for r in t] + [MatchRow("1000:0900", "lib_a.f0", (LIB,), ())]
    s = score(t, m, sizes, LIB)
    assert (s.false_positive, s.small_false_positive) == (0, 1)
    assert s.passes is True


def test_unknown_size_is_conservative_and_counted():
    t = truth(3)
    sizes = {t[0].address: 32}   # t[1], t[2] have no size
    s = score(t, [hit(t[0])], sizes, LIB)
    assert (s.correct, s.missed) == (1, 2)       # treated as >= MIN
    assert s.unknown_size == 2


def test_duplicate_match_address_rejected():
    t = truth(1)
    with pytest.raises(ValueError):
        score(t, [hit(t[0]), hit(t[0])], sizes_for(t), LIB)


def test_passes_needs_both_bars():
    t = truth(10)
    m = [hit(r) for r in t[:7]]          # recall 0.7, no wrong
    s = score(t, m, sizes_for(t), LIB)
    assert s.wrong_fraction == 0.0 and s.recall == pytest.approx(0.7)
    assert s.passes is False


def test_csv_roundtrip(tmp_path):
    rows = [MatchRow("1000:0010", "lib_a.f", ("A/1/x", "A/2/x"), ("lib_a.f",)),
            MatchRow("1000:0020", "", (), ("lib_a.g", "lib_b.h"))]
    p = tmp_path / "m.csv"
    write_matches(rows, p)
    assert p.read_text().splitlines()[0] == "address,matched_name,libraries,candidates"
    assert read_matches(p) == rows


def test_read_sizes(tmp_path):
    p = tmp_path / "f.csv"
    p.write_text("address,name,source,body_size\n1000:0010,a,IMPORTED,7\n1000:0020,b,DEFAULT,40\n")
    assert read_sizes(p) == {0x10010: 7, 0x10020: 40}


def test_same_location_two_spellings_scores_correct():
    t = [NameRow("1000:0010", "f", "lib_a", "tpmap")]
    m = [MatchRow("1001:0000", "lib_a.f", (LIB,), ())]       # 0x10010 either way
    s = score(t, m, {"0fff:0020": 32}, LIB)                  # 0x10010 a third way
    assert (s.correct, s.wrong, s.missed, s.false_positive) == (1, 0, 0, 0)
    assert s.unknown_size == 0


def test_duplicate_match_after_normalisation_rejected():
    t = truth(1)
    a = MatchRow("1000:0010", "lib_a.f0", (LIB,), ())
    b = MatchRow("1001:0000", "lib_a.f0", (LIB,), ())
    with pytest.raises(ValueError):
        score(t, [a, b], {}, LIB)


def test_duplicate_truth_address_rejected():
    t = [NameRow("1000:0010", "f", "lib_a", "tpmap"), NameRow("1001:0000", "g", "lib_a", "tpmap")]
    with pytest.raises(ValueError):
        score(t, [], {}, LIB)


def test_alias_truth_accepts_either_name():
    """Rows marked tpmap-alias (the TP 4.0 truth rule) at one address are one truth row: a
    match with either name is correct, another name is wrong, and the outcome carries the
    matched name."""
    a = [NameRow("1000:0010", "HiResColor", "Graph3", "tpmap-alias"),
         NameRow("1001:0000", "GraphBackground", "Graph3", "tpmap-alias")]
    other = NameRow("1000:0020", "Plot", "Graph3", "tpmap")
    sz = {"1000:0010": 32, other.address: 32}
    for name, want in (("Graph3.GraphBackground", "correct"), ("Graph3.HiResColor", "correct"),
                       ("Graph3.Plot", "wrong")):
        rows = outcomes(a + [other], [MatchRow("1000:0010", name, (OTHER,), ())], sz, LIB)
        assert [(o.address, o.outcome) for o in rows] == [
            ("1000:0010", want), ("1000:0020", "missed")]
        assert rows[0].truth_name == (name if want == "correct" else "Graph3.HiResColor")
    s = score(a + [other], [], sz, LIB)
    assert (s.correct, s.wrong, s.missed) == (0, 0, 2)


def test_alias_needs_every_row_marked_and_one_unit():
    """An unmarked row, an @init or a second unit at the address is still a duplicate."""
    al = NameRow("1000:0010", "HiResColor", "Graph3", "tpmap-alias")
    for second in (NameRow("1000:0010", "GraphBackground", "Graph3", "tpmap"),
                   NameRow("1000:0010", "@init", "Graph3", "tpmap-alias"),
                   NameRow("1000:0010", "GraphBackground", "Graph", "tpmap-alias"),
                   NameRow("1000:0010", "HiResColor", "Graph3", "tpmap-alias")):
        with pytest.raises(ValueError, match="two truth rows"):
            score([al, second], [], {}, LIB)


def test_read_sizes_normalises_and_rejects_duplicates(tmp_path):
    p = tmp_path / "f.csv"
    p.write_text("address,name,source,body_size\n1001:0000,a,X,7\n")
    assert read_sizes(p) == {0x10010: 7}
    p.write_text("address,name,source,body_size\n1001:0000,a,X,7\n1000:0010,b,X,7\n")
    with pytest.raises(ValueError):
        read_sizes(p)


def test_read_matches_keeps_display_address(tmp_path):
    p = tmp_path / "m.csv"
    write_matches([MatchRow("1001:0000", "a.b", (LIB,), ())], p)
    assert read_matches(p)[0].address == "1001:0000"


def test_bad_address_rejected():
    with pytest.raises(ValueError):
        score([NameRow("zz", "f", "lib_a", "tpmap")], [], {}, LIB)


def test_boundary_wrong_fraction_exactly_001_passes():
    # 99 correct + 1 false positive -> wrong_fraction == 1/100 == 0.01
    t = truth(99)
    fp = MatchRow("2000:0000", "lib_a.f0", (LIB,), ())
    s = score(t, [hit(r) for r in t] + [fp], sizes_for(t), LIB)
    assert s.wrong_fraction == MAX_WRONG_FRACTION
    assert s.passes is True


def test_boundary_recall_exactly_080_passes():
    t = truth(10)
    s = score(t, [hit(r) for r in t[:8]], sizes_for(t), LIB)
    assert s.recall == MIN_RECALL
    assert s.passes is True


# --- per-row outcomes ----------------------------------------------------------------------

from tpfidb.validate import Outcome, outcomes, read_outcomes, summarize, write_outcomes  # noqa: E402


def test_outcomes_one_row_per_truth_and_per_off_truth_match():
    t = truth(4)
    fp = MatchRow("1000:0400", "lib_a.f0", (LIB,), ())
    m = [hit(t[0]), hit(t[1], name="lib_a.f9"), hit(t[2], libs=(OTHER,)), fp]
    sz = sizes_for(t) | {t[3].address: 8, fp.address: 40}
    rows = outcomes(t, m, sz, LIB)
    assert [(o.address, o.outcome, o.small) for o in rows] == [
        ("1000:0000", "correct", False), ("1000:0020", "wrong", False),
        ("1000:0040", "correct", False), ("1000:0060", "missed", True),
        ("1000:0400", "false_positive", False)]
    assert rows[1] == Outcome("1000:0020", "lib_a.f1", "tpmap", 32, False, "lib_a.f9", (LIB,),
                              "wrong")
    assert rows[4].truth_name == "" and rows[4].source == ""


def test_summarize_equals_score_and_pools_programs():
    t = truth()
    m = [hit(r) for r in t[:8]] + [hit(t[8], name="lib_a.x")]
    s = score(t, m, sizes_for(t), LIB)
    o = outcomes(t, m, sizes_for(t), LIB)
    assert summarize(o) == s
    pooled = summarize(o + o)
    assert (pooled.correct, pooled.wrong, pooled.missed) == (16, 2, 2)
    assert pooled.recall == s.recall


def test_outcomes_round_trip(tmp_path):
    t = truth(3)
    o = outcomes(t, [hit(t[0], libs=(LIB, OTHER))], {t[0].address: 20}, LIB)
    write_outcomes(o, tmp_path / "d.csv")
    assert read_outcomes(tmp_path / "d.csv") == o
