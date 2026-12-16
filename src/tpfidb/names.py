"""Name rows: the shared schema between map parsers and the FidDb builder.

CSV header is exactly `address,name,unit,source`. `address` is `seg:off` as Ghidra prints
it (lower-case hex, 4 digits each); `name` is the undecorated source name; `unit` is the
object/unit it came from; `source` says which parser produced the row.
"""
import csv
from dataclasses import dataclass
from pathlib import Path

HEADER = ["address", "name", "unit", "source"]
# Every producer's `source` value: the 6.0 tiers, `carried` (a 6.0 1990 name on
# byte-identical 1991 code), tpmap, syspas (7.x externals), rtl (reviewed 7.x RTL rows),
# rtlsrc (reviewed rows of data/inputs/rtl-names-<slug>.csv: RTL source labels placed by
# rtlalign, any version), fidtwin (reviewed rows of data/inputs/fid-twins-<slug>.csv: a
# routine whose FID full hash equals a reviewed name of another version; 4.0).
# read_names rejects anything else, so a typo cannot slip through.
SOURCES = frozenset({"exact", "same-code", "same-slot", "hand", "carried", "tpmap", "syspas",
                     "rtl", "rtlsrc", "fidtwin"})
# A held-out truth file may also hold tpmap-alias rows (4.0 only, heldout.tpmap_truth: a map
# public that shares its address with another public of its unit, a reviewed alias of
# data/inputs/tpmap-aliases.csv; validate accepts either name). Only read_names(truth=True)
# accepts them, so an alias row can never become a library name.
TRUTH_SOURCES = SOURCES | {"tpmap-alias"}


@dataclass(frozen=True)
class NameRow:
    address: str
    name: str
    unit: str
    source: str


def qualified(row: NameRow) -> str:
    return f"{row.unit}.{row.name}"


def write_names(rows, path_or_file) -> None:
    """Write rows as CSV to a path, or to an open text file (use newline='')."""
    if isinstance(path_or_file, (str, Path)):
        with open(path_or_file, "w", newline="") as f:
            write_names(rows, f)
        return
    w = csv.writer(path_or_file, lineterminator="\n")
    w.writerow(HEADER)
    for r in rows:
        w.writerow([r.address, r.name, r.unit, r.source])


def read_names(path, *, truth: bool = False) -> list[NameRow]:
    """The rows of a names CSV. `truth=True` reads a held-out truth file, which may also hold
    `tpmap-alias` rows (TRUTH_SOURCES); every other names file refuses them."""
    allowed = TRUTH_SOURCES if truth else SOURCES
    with open(path, newline="") as f:
        r = csv.reader(f)
        if next(r, None) != HEADER:
            raise ValueError(f"{path}: header is not {','.join(HEADER)}")
        out = []
        for n, row in enumerate(r, 2):
            if len(row) != 4:
                raise ValueError(f"{path}:{n}: expected 4 fields, got {len(row)}")
            if row[3] not in allowed:
                raise ValueError(f"{path}:{n}: source {row[3]!r} is not one of "
                                 f"{', '.join(sorted(allowed))}")
            out.append(NameRow(*row))
        return out
