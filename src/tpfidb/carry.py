"""carry: carry TP 6.0 System names from one release to another where the code is unchanged.

Why it exists: TP 6.0 shipped twice (10-23-1990 and 6-11-1991). The 1990 System entries were
named by tier (tiers.py, spec §12); the 1991 TPU keeps the same entry table, and most entries'
code is unchanged. A 1990 name is carried to the 1991 entry at the same index only where the
TPU code proves it is the same routine, never by index alone.

CARRY RULE (`carry`): entry k is carried when both units have k with an extent
(tiers.extents), the two extents have the same length, the same fixup byte positions, equal
bytes at every other position, at least tiers.MIN_EXACT_BYTES unmasked bytes, equal
relocation records (`relocs_in`: type, ref, target and extent-relative patch of every record
patching inside the extent), and k is named. Without the reloc clause this is the `exact`
test of tiers.exact_indices, applied release to release; the clause makes masked bytes count
only where the linker would write the same thing (same record), so two routines that differ
only in what a fixup points at are not the same code. On 6.0 1990 -> 1991 it changes no
outcome (all records of the carried entries are identical).

LAYOUT: the two units must have the same entry index set and the same (block, offset) per
entry (dummies included); otherwise `carry` raises ValueError. Block SIZES may differ (that is
why full-link addresses differ between releases), so they are not compared.
"""
import os
from pathlib import Path

from .names import NameRow, read_names
from .tiers import MIN_EXACT_BYTES, NAMED_TIERS, SYSTEM, _span, extents
from .tpu import SystemUnit


def relocs_in(unit: SystemUnit, ext: tuple[int, int, int]) -> list[tuple[int, int, int, int]]:
    """(patch - lo, type, ref, target) for each relocation record of ext's block whose patch
    lies in ext = (block, lo, hi), sorted."""
    b, lo, hi = ext
    return sorted((r.patch - lo, r.type, r.ref, r.target)
                  for r in unit.blocks[b].relocs if lo <= r.patch < hi)


def _layout(unit: SystemUnit) -> dict[int, tuple[int | None, int]]:
    out: dict[int, tuple[int | None, int]] = {}
    for e in unit.entries:
        out[e.index] = (e.block, e.offset)
    return out


def check_layout(unit_from: SystemUnit, unit_to: SystemUnit) -> None:
    """Raise ValueError when the entry index sets or (block, offset) positions differ."""
    a, b = _layout(unit_from), _layout(unit_to)
    if a.keys() != b.keys():
        only_a = sorted(a.keys() - b.keys())
        only_b = sorted(b.keys() - a.keys())
        raise ValueError(f"entry index sets differ: only in from {only_a}, only in to {only_b}")
    moved = [k for k in sorted(a) if a[k] != b[k]]
    if moved:
        k = moved[0]
        raise ValueError(f"entry positions differ at {len(moved)} indices, first {k}: "
                         f"(block, offset) {a[k]} vs {b[k]}")


def same_code(unit_from: SystemUnit, unit_to: SystemUnit, k: int,
              ext_from: dict | None = None, ext_to: dict | None = None) -> bool:
    """True when entry k passes the CARRY RULE's code test (module doc), names aside."""
    xa = ext_from if ext_from is not None else extents(unit_from)
    xb = ext_to if ext_to is not None else extents(unit_to)
    if k not in xa or k not in xb:
        return False
    ca, ma = _span(unit_from, xa[k])
    cb, mb = _span(unit_to, xb[k])
    if len(ca) != len(cb) or ma != mb or len(ca) - len(ma) < MIN_EXACT_BYTES:
        return False
    if not all(i in ma or ca[i] == cb[i] for i in range(len(ca))):
        return False
    return relocs_in(unit_from, xa[k]) == relocs_in(unit_to, xb[k])


def carry(unit_from: SystemUnit, unit_to: SystemUnit,
          named: dict[int, str]) -> tuple[dict[int, str], list[int]]:
    """(index -> carried name, sorted indices of named entries NOT carried). Raises
    ValueError on a layout mismatch (module doc)."""
    check_layout(unit_from, unit_to)
    xa, xb = extents(unit_from), extents(unit_to)
    carried: dict[int, str] = {}
    missed: list[int] = []
    for k in sorted(named):
        if same_code(unit_from, unit_to, k, xa, xb):
            carried[k] = named[k]
        else:
            missed.append(k)
    return carried, missed


def write_all(outputs: list[tuple[Path, str]]) -> None:
    """Write every (path, text) or none: each goes to a temp sibling first, and only when all
    temps are written are they renamed into place. Temps are removed on failure. Shared by
    scripts/tpcarry and scripts/tpxmatch."""
    temps: list[Path] = []
    try:
        for path, text in outputs:
            tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
            temps.append(tmp)
            with open(tmp, "w", newline="") as f:
                f.write(text)
        for (path, _), tmp in zip(outputs, temps):
            os.replace(tmp, path)
    finally:
        for tmp in temps:
            tmp.unlink(missing_ok=True)


def read_named_rows(path, full_link: dict[int, str], sources: tuple[str, ...] = NAMED_TIERS
                    ) -> tuple[list[NameRow], dict[str, NameRow]]:
    """(rows, address -> row) of a full-link System names CSV naming the unit whose full-link
    addresses are `full_link` (tiers.full_link_addresses). Every row must be unit System, at
    some entry's full-link address, with a source in `sources` (default tiers.NAMED_TIERS), and
    each address appear once; otherwise ValueError. The one check tpcarry (--names-from) and
    tpxmatch (--names-old; `carried` added only with --names-old-carried) share."""
    rows = read_names(path)
    by_addr: dict[str, NameRow] = {}
    known = set(full_link.values())
    for r in rows:
        if r.unit != SYSTEM:
            raise ValueError(f"{path}: row {r.address} {r.name}: unit {r.unit!r} is not System")
        if r.address not in known:
            raise ValueError(f"{path}: row {r.address} {r.name}: no entry has that full-link "
                             f"address")
        if r.source not in sources:
            raise ValueError(f"{path}: row {r.address} {r.name}: source {r.source!r} is not a "
                             f"naming tier {sources}")
        if r.address in by_addr:
            raise ValueError(f"{path}: address {r.address} listed twice")
        by_addr[r.address] = r
    return rows, by_addr
