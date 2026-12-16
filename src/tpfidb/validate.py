"""Score Function ID matches against ground-truth names.

Truth rows are the LIBRARY functions that are present in the held-out program (the caller
filters by unit). A match row says what FID applied at an address. Definitions:

- correct: a match at a truth address whose name equals the truth `unit.name`, whichever
  library supplied it. Identical code may be named from another version's library (every
  program is matched against the whole database), and the name is what a user sees; the
  libraries stay in the outcome, and the accuracy report's `correct_single_library` counts
  the correct rows matched from exactly one library, which may be another version's.
- wrong: a match at a truth address with a different name.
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
the truth and in the sizes, with one exception: a genuine ALIAS in the truth, rows that the
TP 4.0 truth rule (heldout.tpmap_truth) marked with source `tpmap-alias`: map publics of
one unit with distinct names at one address (GR3DEMO: Graph3's HiResColor and
GraphBackground are one routine). Every row at that address must be so marked. It is one
truth row, and a match with EITHER name is correct; its outcome carries the matched name
when that is one of them, else the first. Any other duplicate still raises.
"""
import csv
from dataclasses import dataclass
from pathlib import Path

from tpfidb.names import NameRow, qualified

MAX_WRONG_FRACTION = 0.01
MIN_RECALL = 0.80
MIN_SIZE_BYTES = 16

ALIAS = "tpmap-alias"   # names.TRUTH_SOURCES: a 4.0 truth alias row (heldout.tpmap_truth)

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
    correct_single_library: int  # correct hits with exactly one reported library (>= MIN)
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

    groups: dict[int, list[NameRow]] = {}
    for row in truth:
        groups.setdefault(linear(row.address), []).append(row)
    for lin, rows in groups.items():
        if len(rows) > 1 and not _alias(rows):
            raise ValueError(f"two truth rows at {rows[1].address} (linear {lin:#x})")
    out: list[Outcome] = []
    truth_addrs: set[int] = set()
    for row in truth:
        lin = linear(row.address)
        if lin in truth_addrs:
            continue      # a later name of an alias: scored with the first
        truth_addrs.add(lin)
        names = [qualified(r) for r in groups[lin]]
        m = by_addr.get(lin)
        if m is None:
            outcome = "missed"
        elif m.matched_name in names:
            outcome = "correct"
        else:
            outcome = "wrong"
        name = m.matched_name if m is not None and m.matched_name in names else names[0]
        sz, small = size(lin)
        out.append(Outcome(row.address, name, row.source, sz, small,
                           m.matched_name if m else "", m.libraries if m else (), outcome))
    for lin, m in by_addr.items():
        if lin in truth_addrs:
            continue
        sz, small = size(lin)
        out.append(Outcome(m.address, "", "", sz, small, m.matched_name, m.libraries,
                           "false_positive"))
    return out


def _alias(rows: list[NameRow]) -> bool:
    """Rows at one address form a genuine alias: all marked `tpmap-alias` (heldout.tpmap_truth),
    one unit, distinct names, no `@init` among them.
    The reviewed list (data/inputs/tpmap-aliases.csv) is not read here: it is enforced when
    the truth file is made (heldout.tpmap_truth raises on any unlisted alias), and every
    library NAMES file refuses the `tpmap-alias` source (names.read_names without truth=True),
    so a marked row can only come from a listed alias."""
    return (all(r.source == ALIAS and r.name != "@init" for r in rows)
            and len({r.unit for r in rows}) == 1
            and len({r.name for r in rows}) == len(rows))


def summarize(rows: list[Outcome]) -> Score:
    """The Score of a list of outcomes; outcomes of several programs pool by concatenation."""
    def n(outcome: str, small: bool) -> int:
        return sum(1 for o in rows if o.outcome == outcome and o.small == small)

    c, w, ms, fp = (n(x, False) for x in ("correct", "wrong", "missed", "false_positive"))
    sc, sw, sms, sfp = (n(x, True) for x in ("correct", "wrong", "missed", "false_positive"))
    single = sum(1 for o in rows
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
    return Score(c, w, ms, single, fp, sc, sw, sms, sfp, unknown, wrong_fraction, recall,
                 passes)


def score(
    truth: list[NameRow],
    matches: list[MatchRow],
    sizes: dict,
) -> Score:
    """`sizes` is keyed by linear address (ints, as `read_sizes` returns) or by `seg:off`."""
    return summarize(outcomes(truth, matches, sizes))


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
        f"correct:               {s.correct}  "
        f"(of which single-library: {s.correct_single_library})",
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
