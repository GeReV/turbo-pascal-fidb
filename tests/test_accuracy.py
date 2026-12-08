"""Pooling per-program outcomes into one per-version score (pure Python)."""
import csv

from tpfidb.accuracy import pool, tier_of_names, write_rows
from tpfidb.names import NameRow
from tpfidb.validate import Outcome, write_outcomes

V6 = "Turbo Pascal/6.0 (10-23-1990)/real-mode"
V7 = "Turbo Pascal/7.0 (1992)/real-mode"


def _o(addr, truth, src, outcome, matched="", libs=(), size=32):
    return Outcome(addr, truth, src, size, size < 16, matched, tuple(libs), outcome)


def test_pool_sums_programs_and_counts_cross_version(tmp_path):
    a = [_o("1000:0000", "System.A", "exact", "correct", "System.A", (V6, V7)),
         _o("1000:0010", "System.B", "same-slot", "wrong", "System.B", (V7,)),
         _o("1000:0020", "System.C", "hand", "missed")]
    b = [_o("1000:0000", "System.A", "exact", "correct", "System.A", (V6,)),
         _o("1000:0040", "", "", "false_positive", "Crt.X", (V6,)),
         _o("1000:0050", "System.D", "exact", "missed", size=8)]
    da, db = tmp_path / "a.csv", tmp_path / "b.csv"
    write_outcomes(a, da)
    write_outcomes(b, db)
    p = pool({"B": db, "A": da})
    s = p.score
    assert (s.correct, s.wrong, s.missed, s.false_positive, s.small_missed) == (2, 1, 1, 1, 1)
    assert s.correct_exact_version == 1 and p.multi_library == 1
    assert p.wrong_version == 1  # B's name is right, 6.0 is not among the libraries
    assert p.by_truth_source["exact"]["correct"] == 2
    assert p.by_truth_source["same-slot"]["wrong"] == 1
    assert p.by_truth_source["(no truth row)"]["false_positive"] == 1
    assert "exact" in p.by_truth_source and p.by_truth_source["exact"]["missed"] == 0
    assert [prog for prog, _ in p.rows] == ["A"] * 3 + ["B"] * 3
    assert p.programs["A"].correct == 1


def test_write_rows_charges_matched_name_to_its_tier(tmp_path):
    da = tmp_path / "a.csv"
    write_outcomes([_o("1000:0010", "System.B", "same-slot", "wrong", "System.Z", (V6,))], da)
    tiers = tier_of_names([NameRow("0000:0000", "Z", "System", "same-code"),
                           NameRow("0000:0010", "Y", "System", "hand"),
                           NameRow("0000:0020", "Y", "System", "exact")])
    assert tiers == {"System.Z": "same-code", "System.Y": "exact|hand"}
    out = tmp_path / "acc.csv"
    write_rows(pool({"A": da}), out, tiers)
    row = next(csv.DictReader(out.open()))
    assert row["program"] == "A" and row["matched_tier"] == "same-code"
    assert row["outcome"] == "wrong" and row["source"] == "same-slot"


def test_fidaccuracy_cli(tmp_path):
    import subprocess
    from pathlib import Path
    da = tmp_path / "a.csv"
    write_outcomes([_o("1000:0000", "System.A", "exact", "correct", "System.A", (V6,))], da)
    script = Path(__file__).resolve().parent.parent / "scripts" / "fidaccuracy"
    out = tmp_path / "acc.csv"
    r = subprocess.run([str(script), "--library", V6, "--out", str(out), f"A={da}"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert r.stdout.splitlines()[-1] == f"ACCURACY {V6}: PASS wrong_fraction=0.0000 recall=1.0000"
    r = subprocess.run([str(script), "--library", V6, "--out", str(out), "nodetail"],
                       capture_output=True, text=True)
    assert r.returncode == 2
