"""tpattribute: every changed accuracy row against a base needs a cause (synthetic + repo)."""
import csv
import subprocess
from pathlib import Path

ROOT = Path(__file__).parent.parent
SCRIPT = ROOT / "scripts" / "tpattribute"

HEADER = ["program", "address", "truth_name", "source", "size", "small", "matched_name",
          "libraries", "outcome", "matched_tier"]
L60 = "Turbo Pascal/6.0 (10-23-1990)/real-mode"
L70 = "Turbo Pascal/7.0 (1992)/real-mode"


def _row(prog, addr, truth, matched, outcome, libs=L60):
    return [prog, addr, truth, "tpmap", "40", "0", matched, libs if matched else "", outcome, ""]


def _write(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(HEADER)
        w.writerows(rows)


def _causes(path, rows):
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["slug", "name", "task", "reason"])
        w.writerows(rows)


def _run(*args):
    return subprocess.run([str(SCRIPT), *map(str, args)], capture_output=True, text=True)


def _setup(tmp_path):
    """Base and new accuracy files for slug 60-1990: one unchanged row, one wrong -> correct
    (Drivers.PrintStr, matched before as a 7.x name), one missed -> correct (Graph.Bar),
    one row new in the new file, one row gone from it."""
    base, new = tmp_path / "base", tmp_path / "new"
    same = _row("ARTY", "1000:0010", "Graph.Line", "Graph.Line", "correct")
    _write(base / "accuracy-60-1990.csv", [
        same,
        _row("TVDEMO", "1000:0100", "Drivers.PrintStr", "Drivers.PrintStr7", "wrong", L70),
        _row("BGIDEMO", "1000:0200", "Graph.Bar", "", "missed"),
        _row("BGIDEMO", "1000:0300", "Memory.SetMemTop", "", "missed"),
    ])
    _write(new / "accuracy-60-1990.csv", [
        same,
        _row("TVDEMO", "1000:0100", "Drivers.PrintStr", "Drivers.PrintStr", "correct"),
        _row("BGIDEMO", "1000:0200", "Graph.Bar", "Graph.Bar", "correct"),
        _row("TVDEMO", "1000:0400", "Memory.SetMemTop", "Memory.SetMemTop", "correct"),
    ])
    return base, new


def test_attribution_flags_unexplained_row(tmp_path):
    base, new = _setup(tmp_path)
    causes = tmp_path / "CAUSES.csv"
    _causes(causes, [["60-1990", "Drivers.PrintStr", "6", "new 6.0 hash from PROBETVX"],
                     ["60-1990", "Memory.SetMemTop", "6", "new 6.0 hash from PROBETVX"]])
    r = _run("--base-dir", base, "--reports", new, "--causes", causes, "--slugs", "60-1990")
    assert r.returncode == 1, r.stderr
    lines = r.stdout.splitlines()
    unexplained = [ln for ln in lines if "UNEXPLAINED" in ln]
    assert len(unexplained) == 1 and "Graph.Bar" in unexplained[0]
    assert "missed -> correct" in unexplained[0]
    assert lines[-1].startswith("TPATTRIBUTE ") and "unexplained=1" in lines[-1]


def test_attribution_accepts_explained_rows(tmp_path):
    base, new = _setup(tmp_path)
    causes = tmp_path / "CAUSES.csv"
    _causes(causes, [["60-1990", "Drivers.PrintStr", "6", "new 6.0 hash from PROBETVX"],
                     ["60-1990", "Memory.SetMemTop", "6", "new 6.0 hash from PROBETVX"],
                     ["60-1990", "Graph.Bar", "6", "synthetic"]])
    r = _run("--base-dir", base, "--reports", new, "--causes", causes, "--slugs", "60-1990")
    assert r.returncode == 0, r.stdout + r.stderr
    out = r.stdout
    # wrong -> correct: the cause matches on the truth name, not the old matched name
    assert "TVDEMO,1000:0100" in out and "wrong -> correct" in out
    # a row present on one side only is a changed row, not a dropped one
    assert "BGIDEMO,1000:0300" in out and "missed -> (absent)" in out
    assert "TVDEMO,1000:0400" in out and "(absent) -> correct" in out
    assert "ARTY,1000:0010" not in out
    assert out.splitlines()[-1] == ("TPATTRIBUTE changed=4 explained=4 lost_correct=0 unused=0 "
                                   "unexplained=0")


def test_attribution_cause_is_per_slug(tmp_path):
    """A cause for another slug does not explain a row."""
    base, new = _setup(tmp_path)
    causes = tmp_path / "CAUSES.csv"
    _causes(causes, [["70", "Drivers.PrintStr", "6", "x"], ["70", "Memory.SetMemTop", "6", "x"],
                     ["70", "Graph.Bar", "6", "x"]])
    r = _run("--base-dir", base, "--reports", new, "--causes", causes, "--slugs", "60-1990")
    assert r.returncode == 1
    assert "unexplained=4" in r.stdout.splitlines()[-1]


def test_attribution_libraries_only_change_counts(tmp_path):
    """A row whose libraries column alone changed is a changed row (a new hash elsewhere)."""
    base, new = tmp_path / "base", tmp_path / "new"
    _write(base / "accuracy-70.csv", [_row("A", "1000:0010", "Drivers.PrintStr",
                                           "Drivers.PrintStr", "correct", L70)])
    _write(new / "accuracy-70.csv", [_row("A", "1000:0010", "Drivers.PrintStr",
                                          "Drivers.PrintStr", "correct", L60 + ";" + L70)])
    causes = tmp_path / "CAUSES.csv"
    _causes(causes, [])
    r = _run("--base-dir", base, "--reports", new, "--causes", causes, "--slugs", "70")
    assert r.returncode == 1
    assert "libraries" in r.stdout and "correct -> correct" in r.stdout


def test_attribution_usage_and_bad_causes(tmp_path):
    assert _run().returncode == 2
    assert _run("--help").returncode == 0
    base, new = _setup(tmp_path)
    bad = tmp_path / "bad.csv"
    bad.write_text("slug,name\n60-1990,Graph.Bar\n")
    r = _run("--base-dir", base, "--reports", new, "--causes", bad, "--slugs", "60-1990")
    assert r.returncode == 2 and "slug,name,task,reason" in r.stderr
    r = _run("--base", "HEAD", "--base-dir", base, "--reports", new, "--causes", bad)
    assert r.returncode == 2


def test_attribution_against_head_is_empty(tmp_path):
    """HEAD's accuracy files (copied out of git) compared with --base HEAD: nothing changed."""
    new = tmp_path / "new"
    new.mkdir()
    for slug in ("55", "60-1990", "60-1991", "70", "701"):
        blob = subprocess.run(["git", "-C", str(ROOT), "show", f"HEAD:reports/accuracy-{slug}.csv"],
                              capture_output=True, check=True).stdout
        (new / f"accuracy-{slug}.csv").write_bytes(blob)
    causes = tmp_path / "CAUSES.csv"
    _causes(causes, [])
    r = _run("--base", "HEAD", "--causes", causes, "--reports", new)
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.splitlines()[-1] == ("TPATTRIBUTE changed=0 explained=0 lost_correct=0 "
                                        "unused=0 unexplained=0")


def _three_causes():
    return [["60-1990", "Drivers.PrintStr", "6", "x"], ["60-1990", "Memory.SetMemTop", "6", "x"],
            ["60-1990", "Graph.Bar", "6", "x"]]


def test_attribution_lost_correct_fails_even_when_explained(tmp_path):
    """A correct row of the base that is no longer correct (or gone) is counted as
    lost_correct and fails the run, even though a cause names it: the stop rule stops on it."""
    base, new = _setup(tmp_path)
    _write(new / "accuracy-60-1990.csv", [
        _row("ARTY", "1000:0010", "Graph.Line", "Graph.Arc", "wrong"),
        _row("TVDEMO", "1000:0100", "Drivers.PrintStr", "Drivers.PrintStr", "correct"),
        _row("BGIDEMO", "1000:0200", "Graph.Bar", "Graph.Bar", "correct"),
        _row("TVDEMO", "1000:0400", "Memory.SetMemTop", "Memory.SetMemTop", "correct"),
    ])
    causes = tmp_path / "CAUSES.csv"
    _causes(causes, _three_causes() + [["60-1990", "Graph.Line", "6", "x"]])
    r = _run("--base-dir", base, "--reports", new, "--causes", causes, "--slugs", "60-1990")
    assert r.returncode == 1, r.stdout + r.stderr
    lost = [ln for ln in r.stdout.splitlines() if "[LOST CORRECT]" in ln]
    assert len(lost) == 1 and "ARTY,1000:0010" in lost[0] and "task 6" in lost[0], lost
    assert "UNEXPLAINED" not in r.stdout
    assert "changed=5 explained=5 lost_correct=1 unused=0 unexplained=0" in r.stdout
    # a correct row that is gone from the new file is lost too
    _write(new / "accuracy-60-1990.csv", [
        _row("TVDEMO", "1000:0100", "Drivers.PrintStr", "Drivers.PrintStr", "correct"),
        _row("BGIDEMO", "1000:0200", "Graph.Bar", "Graph.Bar", "correct"),
        _row("TVDEMO", "1000:0400", "Memory.SetMemTop", "Memory.SetMemTop", "correct"),
    ])
    r = _run("--base-dir", base, "--reports", new, "--causes", causes, "--slugs", "60-1990")
    assert r.returncode == 1 and "lost_correct=1" in r.stdout, r.stdout
    assert "correct -> (absent) [LOST CORRECT]" in r.stdout, r.stdout


def test_attribution_duplicate_cause_exits_2(tmp_path):
    base, new = _setup(tmp_path)
    causes = tmp_path / "CAUSES.csv"
    _causes(causes, _three_causes() + [["60-1990", "Graph.Bar", "7", "again"]])
    r = _run("--base-dir", base, "--reports", new, "--causes", causes, "--slugs", "60-1990")
    assert r.returncode == 2, r.stdout + r.stderr
    assert "duplicate cause 60-1990,Graph.Bar" in r.stderr, r.stderr
    assert "Traceback" not in r.stderr
    # a mistyped slug would never be counted as unused (it is never compared): refused
    _causes(causes, _three_causes() + [["60-190", "Graph.Bar", "6", "typo"]])
    r = _run("--base-dir", base, "--reports", new, "--causes", causes, "--slugs", "60-1990")
    assert r.returncode == 2 and "unknown slug '60-190'" in r.stderr, r.stderr


def test_attribution_unused_cause_fails_and_is_named(tmp_path):
    """A cause of a compared slug that names no changed row is reported and fails; a cause
    of a slug that was not compared is out of scope."""
    base, new = _setup(tmp_path)
    causes = tmp_path / "CAUSES.csv"
    _causes(causes, _three_causes() + [["60-1990", "Graph.Circle", "6", "stale"],
                                        ["70", "Graph.Circle", "6", "other slug"]])
    r = _run("--base-dir", base, "--reports", new, "--causes", causes, "--slugs", "60-1990")
    assert r.returncode == 1, r.stdout + r.stderr
    lines = r.stdout.splitlines()
    assert "UNUSED CAUSE 60-1990,Graph.Circle (task 6)" in lines
    assert not any("UNUSED CAUSE 70," in ln for ln in lines)
    assert lines[-1] == ("TPATTRIBUTE changed=4 explained=4 lost_correct=0 unused=1 "
                         "unexplained=0")


def test_attribution_missing_column_exits_2(tmp_path):
    base, new = _setup(tmp_path)
    causes = tmp_path / "CAUSES.csv"
    _causes(causes, _three_causes())
    with open(new / "accuracy-60-1990.csv", newline="") as f:
        rows = list(csv.reader(f))
    drop = rows[0].index("outcome")
    with open(new / "accuracy-60-1990.csv", "w", newline="") as f:
        csv.writer(f).writerows([r[:drop] + r[drop + 1:] for r in rows])
    r = _run("--base-dir", base, "--reports", new, "--causes", causes, "--slugs", "60-1990")
    assert r.returncode == 2, r.stdout + r.stderr
    assert "missing column(s) outcome" in r.stderr and "Traceback" not in r.stderr, r.stderr
