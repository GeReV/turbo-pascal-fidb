"""accuracy: pool fidvalidate --detail outcomes over a version's held-out programs.

Why it exists: the done bar is stated per VERSION, over all of its held-out programs together
(spec §6, §10), so the per-program outcomes are pooled by concatenation (validate.summarize)
rather than averaging per-program fractions. The pooled rows, with a program column, are the
committed reports/accuracy-<slug>.csv (names, addresses and counts only).

Cross-version (spec §6): every program is matched against the WHOLE database, so a row's
`libraries` says which versions FID reported. Besides validate's correct / wrong split this
counts:
  wrong_version   wrong only because the true version is missing (the name is right);
  multi_library   correct, with more than one library reported (identical code across
                  versions); the stricter single-library count is Score.correct_exact_version.
Tiers (6.0): `by_truth_source` counts outcomes per truth source (the tier of the true name);
`matched_tier` gives the tier of an applied System name in the 6.0 tier CSV, so a wrong name
can be charged to the tier that supplied it.
"""
import csv
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from .names import NameRow, qualified
from .validate import OUTCOME_HEADER, Outcome, Score, read_outcomes, summarize

HEADER = ["program"] + OUTCOME_HEADER + ["matched_tier"]


@dataclass(frozen=True)
class Pooled:
    rows: list[tuple[str, Outcome]]  # (program, outcome)
    score: Score
    wrong_version: int               # >= MIN rows, wrong although the name is right
    multi_library: int               # >= MIN correct rows reporting several libraries
    by_truth_source: dict[str, Counter]   # source -> Counter(outcome), >= MIN rows only
    programs: dict[str, Score]


def pool(details: dict[str, Path]) -> Pooled:
    rows: list[tuple[str, Outcome]] = []
    programs = {}
    for prog in sorted(details):
        o = read_outcomes(details[prog])
        programs[prog] = summarize(o)
        rows += [(prog, x) for x in o]
    big = [o for _, o in rows if not o.small]
    by_source: dict[str, Counter] = {}
    for o in big:
        by_source.setdefault(o.source or "(no truth row)", Counter())[o.outcome] += 1
    return Pooled(
        rows=rows,
        score=summarize([o for _, o in rows]),
        wrong_version=sum(1 for o in big if o.outcome == "wrong"
                          and o.matched_name == o.truth_name),
        multi_library=sum(1 for o in big if o.outcome == "correct" and len(o.libraries) > 1),
        by_truth_source=by_source,
        programs=programs,
    )


def tier_of_names(tier_rows: list[NameRow]) -> dict[str, str]:
    """`Unit.Name` -> tier, from the 6.0 tier CSV. A name carried by two tiers maps to
    'tier1|tier2' (sorted), so it is never charged to one silently."""
    seen: dict[str, set[str]] = {}
    for r in tier_rows:
        seen.setdefault(qualified(r), set()).add(r.source)
    return {k: "|".join(sorted(v)) for k, v in seen.items()}


def write_rows(p: Pooled, path, tiers: dict[str, str] | None = None) -> None:
    tiers = tiers or {}
    with open(path, "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(HEADER)
        for prog, o in p.rows:
            w.writerow([prog, o.address, o.truth_name, o.source,
                        "" if o.size is None else o.size, int(o.small), o.matched_name,
                        ";".join(o.libraries), o.outcome, tiers.get(o.matched_name, "")])
