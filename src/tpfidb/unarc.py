"""Unpack a Borland .ARC archive with Borland's own UNPACK.COM, run under DOSBox-X.

Why it exists: TP 5.5 ships most of its files (units' source, demos, BGI, docs) inside
SEA-ARC-format `.ARC` archives ("Squashed"/"Crunched" members). No vetted host unpacker is
in use here, so the archive is unpacked by the program the disks carry for that purpose, and
the result is checked against the archive's own listing and CRC test, never trusted blindly.

`unarc()` runs the measured four-line recipe (RECIPE) in a fresh, space-free scratch dir
holding only `UNPACK.COM` and the archive as `X.ARC` (UNPACK appends `.ARC` to its argument).
DOSBox-X returns no DOS errorlevel, so success is judged from the files written:
  - LIST.TXT (`UNPACK /V`) gives each member's name and length, and its total line must
    agree with the member rows (count and length sum);
  - TEST.TXT (`UNPACK /T`) must say `Ok` for every listed member and contain no failure line;
  - OUT must hold exactly the listed names (case-insensitive), each with the listed length
    and the listed CRC (ARC CRC-16, recomputed here over the file UNPACK wrote: /T only
    tests the archive, so this is what checks the extracted bytes).
Only then are the files copied to `out/` under their upper-case names; on any failure
UnarcError is raised and nothing is copied.
"""

from __future__ import annotations

import re
import shutil
import tempfile
from pathlib import Path

from tpfidb import dosrun

RECIPE = [
    "UNPACK /V X > LIST.TXT",
    "UNPACK /T X > TEST.TXT",
    "MD OUT",
    "UNPACK X OUT > LOG.TXT",
]

# Member row: NAME LENGTH METHOD SIZE RATIO% MM-DD-YY HH:MM:SS CRC
_MEMBER = re.compile(
    r"^(?P<name>\S+)\s+(?P<len>\d+)\s+\S+\s+\d+\s+-?\d+%\s+"
    r"\d\d-\d\d-\d\d\s+\d\d:\d\d:\d\d\s+(?P<crc>[0-9A-Fa-f]{4})\s*$"
)
# Total row: COUNT(4 digits) LENGTH SIZE RATIO%
_TOTAL = re.compile(r"^(?P<cnt>\d{4})\s+(?P<len>\d+)\s+\d+\s+-?\d+%\s*$")
_TESTING = re.compile(r"^Testing:\s+(?P<name>\S+)\s+(?P<verdict>.*?)\s*$")


class UnarcError(Exception):
    """The archive could not be unpacked, or the result failed a check."""


def arc_crc16(data: bytes) -> int:
    """The CRC-16 ARC stores per member: reflected poly 0xA001 (0x8005), init 0."""
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0xA001 if crc & 1 else crc >> 1
    return crc


def parse_listing_crcs(text: str) -> dict[str, int]:
    """NAME -> the CRC-16 column of an `UNPACK /V` listing (validated as parse_listing)."""
    return {name: crc for name, _, crc in _parse_rows(text)}


def parse_listing(text: str) -> list[tuple[str, int]]:
    """(NAME, length) per member of an `UNPACK /V` listing, in listing order.

    Raises UnarcError if there is no single total line or it disagrees with the rows."""
    return [(name, n) for name, n, _ in _parse_rows(text)]


def _parse_rows(text: str) -> list[tuple[str, int, int]]:
    rows: list[tuple[str, int, int]] = []
    totals: list[tuple[int, int]] = []
    for raw in text.splitlines():
        line = raw.strip()
        if m := _MEMBER.match(line):
            rows.append((m["name"].upper(), int(m["len"]), int(m["crc"], 16)))
        elif m := _TOTAL.match(line):
            totals.append((int(m["cnt"]), int(m["len"])))
    if len(totals) != 1:
        raise UnarcError(f"listing has {len(totals)} total lines, expected 1")
    members = [(name, n) for name, n, _ in rows]
    cnt, length = totals[0]
    if cnt != len(members) or length != sum(n for _, n in members):
        raise UnarcError(
            f"listing total says {cnt} files / {length} bytes, rows give "
            f"{len(members)} files / {sum(n for _, n in members)} bytes"
        )
    names = [n for n, _ in members]
    if len(set(names)) != len(names):
        raise UnarcError("listing names a member twice")
    return rows


def parse_test(text: str) -> tuple[set[str], list[str]]:
    """(names reported `Ok`, failure lines) from an `UNPACK /T` run.

    A failure line is any `Testing:` line whose verdict is not `Ok` (e.g. `fails CRC`) and
    any other non-blank line except the `Reading:` header (e.g. `Error: ...`)."""
    ok: set[str] = set()
    fails: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("Reading:"):
            continue
        m = _TESTING.match(line)
        if m and m["verdict"] == "Ok":
            ok.add(m["name"].upper())
        else:
            fails.append(line)
    return ok, fails


def _read(path: Path) -> str:
    if not path.is_file():
        raise UnarcError(f"UNPACK wrote no {path.name}")
    return path.read_bytes().decode("cp437")


def unarc(arc: Path, unpack_com: Path, out: Path, timeout_s: int = 120) -> list[tuple[str, int]]:
    """Unpack `arc` into `out/` (created; must not hold any member name). Returns the listing."""
    arc, unpack_com, out = Path(arc), Path(unpack_com), Path(out)
    work = Path(tempfile.mkdtemp(prefix="tpunarc."))
    try:
        if " " in str(work):
            raise UnarcError(f"scratch dir has a space (dosrun needs none): {work}")
        shutil.copyfile(unpack_com, work / "UNPACK.COM")
        shutil.copyfile(arc, work / "X.ARC")
        r = dosrun.run_dos(work, RECIPE, timeout_s=timeout_s)
        if r.returncode != 0:
            raise UnarcError(f"{arc.name}: DOSBox-X run failed (rc {r.returncode})")
        listing = _read(work / "LIST.TXT")
        members = parse_listing(listing)
        crcs = parse_listing_crcs(listing)
        if not members:
            raise UnarcError(f"{arc.name}: listing has no members")
        ok, fails = parse_test(_read(work / "TEST.TXT"))
        if fails:
            raise UnarcError(f"{arc.name}: test failures: {'; '.join(fails)}")
        want = dict(members)
        if ok != set(want):
            raise UnarcError(
                f"{arc.name}: test Ok set differs from listing: "
                f"missing {sorted(set(want) - ok)}, extra {sorted(ok - set(want))}"
            )
        od = work / "OUT"
        if not od.is_dir():
            raise UnarcError(f"{arc.name}: UNPACK made no OUT dir")
        got: dict[str, Path] = {}
        for p in od.iterdir():
            key = p.name.upper()
            if not p.is_file() or key not in want or key in got:
                raise UnarcError(f"{arc.name}: unexpected entry in OUT: {p.name}")
            got[key] = p
        missing = sorted(set(want) - set(got))
        if missing:
            raise UnarcError(f"{arc.name}: not unpacked: {missing}")
        for name, n in members:
            size = got[name].stat().st_size
            if size != n:
                raise UnarcError(f"{arc.name}: {name} is {size} bytes, listing says {n}")
            crc = arc_crc16(got[name].read_bytes())
            if crc != crcs[name]:
                raise UnarcError(
                    f"{arc.name}: {name} has CRC {crc:04X}, listing says {crcs[name]:04X}"
                )
        out.mkdir(parents=True, exist_ok=True)
        for name, _ in members:
            if (out / name).exists():
                raise UnarcError(f"{out / name} already exists")
        for name, _ in members:
            shutil.copyfile(got[name], out / name)
        return members
    finally:
        shutil.rmtree(work, ignore_errors=True)


def find_inputs(src: Path) -> tuple[list[Path], list[Path]]:
    """(UNPACK.COM paths, *.ARC paths) directly under `src/files/*/`, sorted."""
    coms: list[Path] = []
    arcs: list[Path] = []
    for disk in sorted(p for p in (Path(src) / "files").glob("*") if p.is_dir()):
        for item in sorted(disk.iterdir()):
            if not item.is_file():
                continue
            if item.name.upper() == "UNPACK.COM":
                coms.append(item)
            elif item.suffix.upper() == ".ARC":
                arcs.append(item)
    return coms, arcs
