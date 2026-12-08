"""Name rows: the shared schema between map parsers and the FidDb builder.

CSV header is exactly `address,name,unit,source`. `address` is `seg:off` as Ghidra prints
it (lower-case hex, 4 digits each); `name` is the undecorated source name; `unit` is the
object/unit it came from; `source` says which parser produced the row.
"""
import csv
from dataclasses import dataclass
from pathlib import Path

HEADER = ["address", "name", "unit", "source"]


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


def read_names(path) -> list[NameRow]:
    with open(path, newline="") as f:
        r = csv.reader(f)
        if next(r, None) != HEADER:
            raise ValueError(f"{path}: header is not {','.join(HEADER)}")
        return [NameRow(*row) for row in r]
