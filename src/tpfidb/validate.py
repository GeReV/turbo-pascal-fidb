"""Score Function ID matches against ground-truth names.

Truth rows are the LIBRARY functions that are present in the held-out program (the caller
filters by unit). A match row says what FID applied at an address. Definitions:

- correct: a match at a truth address whose name equals the truth `unit.name` AND whose
  reported libraries include `true_library`.
- wrong: a match at a truth address with a different name, or with the true library absent.
- missed: a truth address with no applied match (an empty matched_name, i.e. FID had
  candidates but applied none, counts as no match).
  So correct + wrong + missed == number of truth rows (split into >= MIN and small sets).
- false_positive: a match at an address that is not a truth row (e.g. the held-out
  program's own functions). Kept OUT of that equation.

Functions under MIN_SIZE_BYTES are scored in separate `small_*` counters and never enter the
fractions. A truth or match address with no known size is treated as >= MIN (conservative)
and truth rows in that state are counted in `unknown_size`.

    wrong_fraction = (wrong + false_positive) / (correct + wrong + false_positive)   [>= MIN]
    recall         = correct / (correct + wrong + missed)                            [>= MIN]
    passes         = both non-None and wrong_fraction <= MAX_WRONG_FRACTION
                     and recall >= MIN_RECALL

Addresses are compared LINEARLY (`seg*16 + off`), not as `seg:off` strings: the truth comes
from `load_seg + map_seg:off` while matches and sizes come from whatever segment Ghidra gave
the MZ block, so one location can be spelled several ways. The strings are kept for display.
Two rows that land on one linear address are duplicates (ValueError), in the matches, in
the truth and in the sizes.
"""
import csv
from dataclasses import dataclass
from pathlib import Path

from tpfidb.names import NameRow, qualified

MAX_WRONG_FRACTION = 0.01
MIN_RECALL = 0.80
MIN_SIZE_BYTES = 16

MATCH_HEADER = ["address", "matched_name", "libraries", "candidates"]


@dataclass(frozen=True)
class MatchRow:
    address: str
    matched_name: str            # "" when FID had candidates but applied none
    libraries: tuple[str, ...]   # family/version/variant of the library(ies) behind the name
    candidates: tuple[str, ...] = ()


@dataclass(frozen=True)
class Score:
    correct: int
    wrong: int
    missed: int
    correct_exact_version: int   # correct hits with exactly one reported library (>= MIN)
    false_positive: int
    small_correct: int
    small_wrong: int
    small_missed: int
    small_false_positive: int
    unknown_size: int            # truth rows with no size, scored as >= MIN
    wrong_fraction: float | None
    recall: float | None
    passes: bool


def linear(address: str) -> int:
    """`seg:off` (hex) -> linear address `seg*16 + off`."""
    try:
        seg, off = address.split(":")
        return int(seg, 16) * 16 + int(off, 16)
    except ValueError:
        raise ValueError(f"bad address {address!r}: expected seg:off in hex") from None


def _split(cell: str) -> tuple[str, ...]:
    return tuple(p for p in cell.split(";") if p)


def read_matches(path) -> list[MatchRow]:
    with open(path, newline="") as f:
        r = csv.reader(f)
        if next(r, None) != MATCH_HEADER:
            raise ValueError(f"{path}: header is not {','.join(MATCH_HEADER)}")
        return [MatchRow(a, n, _split(libs), _split(c)) for a, n, libs, c in r]


def write_matches(rows, path) -> None:
    with open(path, "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(MATCH_HEADER)
        for m in rows:
            w.writerow([m.address, m.matched_name, ";".join(m.libraries), ";".join(m.candidates)])


def read_sizes(path) -> dict[int, int]:
    """`linear address -> body_size` from an ExportFunctions CSV."""
    with open(path, newline="") as f:
        r = csv.DictReader(f)
        need = {"address", "body_size"}
        if not need <= set(r.fieldnames or []):
            raise ValueError(f"{path}: needs columns address,body_size")
        out: dict[int, int] = {}
        for row in r:
            lin = linear(row["address"])
            if lin in out:
                raise ValueError(f"{path}: two function rows at {row['address']} (linear {lin:#x})")
            out[lin] = int(row["body_size"])
        return out


OUTCOME_HEADER = ["address", "truth_name", "source", "size", "small", "matched_name",
                  "libraries", "outcome"]


@dataclass(frozen=True)
class Outcome:
    """One scored row: a truth row (correct / wrong / missed) or an applied match off the
    truth rows (false_positive; truth_name and source empty)."""
    address: str
    truth_name: str              # Unit.Name, "" for a false positive
    source: str                  # the truth row's source (6.0: the tier), "" for a false positive
    size: int | None             # Ghidra body size, None when unknown (scored as >= MIN)
    small: bool                  # size < MIN_SIZE_BYTES: kept out of the fractions
    matched_name: str            # "" when nothing was applied
    libraries: tuple[str, ...]
    outcome: str                 # correct | wrong | missed | false_positive


def outcomes(
    truth: list[NameRow],
    matches: list[MatchRow],
    sizes: dict,
    true_library: str,
) -> list[Outcome]:
    """Per-row outcomes, truth rows in input order then false positives in match order.
    `sizes` is keyed by linear address (ints, as `read_sizes` returns) or by `seg:off`."""
    sizes = {(linear(k) if isinstance(k, str) else k): v for k, v in sizes.items()}
    by_addr: dict[int, MatchRow] = {}
    for m in matches:
        if not m.matched_name:
            continue          # candidates only: nothing was applied here
        lin = linear(m.address)
        if lin in by_addr:
            raise ValueError(f"two matches at {m.address} (linear {lin:#x})")
        by_addr[lin] = m

    def size(addr: int) -> tuple[int | None, bool]:
        sz = sizes.get(addr)
        return sz, sz is not None and sz < MIN_SIZE_BYTES

    out: list[Outcome] = []
    truth_addrs: set[int] = set()
    for row in truth:
        lin = linear(row.address)
        if lin in truth_addrs:
            raise ValueError(f"two truth rows at {row.address} (linear {lin:#x})")
        truth_addrs.add(lin)
        m = by_addr.get(lin)
        if m is None:
            outcome = "missed"
        elif m.matched_name == qualified(row) and true_library in m.libraries:
            outcome = "correct"
        else:
            outcome = "wrong"
        sz, small = size(lin)
        out.append(Outcome(row.address, qualified(row), row.source, sz, small,
                           m.matched_name if m else "", m.libraries if m else (), outcome))
    for lin, m in by_addr.items():
        if lin in truth_addrs:
            continue
        sz, small = size(lin)
        out.append(Outcome(m.address, "", "", sz, small, m.matched_name, m.libraries,
                           "false_positive"))
    return out


def summarize(rows: list[Outcome]) -> Score:
    """The Score of a list of outcomes; outcomes of several programs pool by concatenation."""
    def n(outcome: str, small: bool) -> int:
        return sum(1 for o in rows if o.outcome == outcome and o.small == small)

    c, w, ms, fp = (n(x, False) for x in ("correct", "wrong", "missed", "false_positive"))
    sc, sw, sms, sfp = (n(x, True) for x in ("correct", "wrong", "missed", "false_positive"))
    exact = sum(1 for o in rows
                if o.outcome == "correct" and not o.small and len(o.libraries) == 1)
    unknown = sum(1 for o in rows if o.outcome != "false_positive" and o.size is None)
    matched = c + w + fp
    wrong_fraction = (w + fp) / matched if matched else None
    recall = c / (c + w + ms) if (c + w + ms) else None
    passes = (
        wrong_fraction is not None
        and recall is not None
        and wrong_fraction <= MAX_WRONG_FRACTION
        and recall >= MIN_RECALL
    )
    return Score(c, w, ms, exact, fp, sc, sw, sms, sfp, unknown, wrong_fraction, recall, passes)


def score(
    truth: list[NameRow],
    matches: list[MatchRow],
    sizes: dict,
    true_library: str,
) -> Score:
    """`sizes` is keyed by linear address (ints, as `read_sizes` returns) or by `seg:off`."""
    return summarize(outcomes(truth, matches, sizes, true_library))


def write_outcomes(rows: list[Outcome], path) -> None:
    with open(path, "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(OUTCOME_HEADER)
        for o in rows:
            w.writerow([o.address, o.truth_name, o.source, "" if o.size is None else o.size,
                        int(o.small), o.matched_name, ";".join(o.libraries), o.outcome])


def read_outcomes(path) -> list[Outcome]:
    with open(path, newline="") as f:
        r = csv.reader(f)
        if next(r, None) != OUTCOME_HEADER:
            raise ValueError(f"{path}: header is not {','.join(OUTCOME_HEADER)}")
        return [Outcome(a, t, src, int(sz) if sz else None, sm == "1", mn, _split(libs), oc)
                for a, t, src, sz, sm, mn, libs, oc in r]


def format_report(s: Score, true_library: str) -> str:
    def frac(x):
        return "n/a" if x is None else f"{x:.4f}"

    lines = [
        f"library under test: {true_library}",
        f"size bar: functions of at least {MIN_SIZE_BYTES} bytes",
        f"correct:               {s.correct}  (of which single-library: {s.correct_exact_version})",
        f"wrong:                 {s.wrong}",
        f"missed:                {s.missed}",
        f"false_positive:        {s.false_positive}",
        f"small correct/wrong/missed/false_positive (< {MIN_SIZE_BYTES} bytes, not scored): "
        f"{s.small_correct}/{s.small_wrong}/{s.small_missed}/{s.small_false_positive}",
        f"truth rows with unknown size (scored as >= {MIN_SIZE_BYTES}): {s.unknown_size}",
        f"wrong_fraction: {frac(s.wrong_fraction)}  (bar <= {MAX_WRONG_FRACTION})",
        f"recall:         {frac(s.recall)}  (bar >= {MIN_RECALL})",
        f"RESULT: {'PASS' if s.passes else 'FAIL'}",
    ]
    return "\n".join(lines)
