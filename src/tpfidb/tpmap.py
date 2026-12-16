"""tpmap: parse a Turbo Pascal compiler detailed map (/GD) into name rows.

Why it exists: the map is the ground truth for where every unit's routines landed in a probe
EXE, so it labels the FidDb training data. Anything not understood raises TpMapError rather
than being dropped: a silently missing name is a silently wrong database.

Rows cover code publics only. `unit` is the owning CODE segment's name (case-normalised for
the standard units, see UNIT_CASE). The first CODE segment is the main program and is
excluded; `@` is a unit's initialisation code and is named `@init`, except System's: only a
TP 4.0 map, which TPMAP.EXE makes, lists a System `@`, on entry 1 (InitTurbo), so it gives no
row there (InitTurbo is named like any other System entry). The caller says whether a map is
TPMAP's (`parse_tpmap(..., tpmap_made=True)`; `made_by_tpmap` tells it from the TPMAP.LOG that
tpcompile leaves beside such a map); a System `@` in any other map raises TpMapError.
Addresses are `load_seg + seg : off`; the load segment is fixed at 0x1000 (the DOS MZ loader
Ghidra uses).
"""
import re
from dataclasses import dataclass
from pathlib import Path

from .names import NameRow

LOAD_SEG = 0x1000
SOURCE = "tpmap"
UNIT_CASE = {"SYSTEM": "System", "CRT": "Crt", "DOS": "Dos", "OVERLAY": "Overlay",
             "PRINTER": "Printer", "GRAPH": "Graph", "TURBO3": "Turbo3", "GRAPH3": "Graph3"}

_SEG = re.compile(r"^\s*([0-9A-F]{5})H ([0-9A-F]{5})H ([0-9A-F]{5})H (\S+)\s+(\S+)")
_PUB = re.compile(r"^\s*([0-9A-F]{4}):([0-9A-F]{4})\s+(\S+)$")
_PUB_HEADER = re.compile(r"^\s*Address\s+Publics by Value\s*$")


class TpMapError(ValueError):
    pass


@dataclass(frozen=True)
class Segment:
    start: int  # linear address
    stop: int   # linear address, inclusive (equals start for a zero-length segment)
    name: str
    cls: str
    length: int | None = None  # the map's Length column; None = stop - start + 1

    def owns(self, linear: int) -> bool:
        """start <= linear < start + length. A zero-length segment (a unit that links no
        code, e.g. 07460H 07460H 00000H DOS) owns nothing: its start is the NEXT segment's
        first byte, so `start <= linear <= stop` would give that unit's first public to it."""
        n = self.stop - self.start + 1 if self.length is None else self.length
        return n > 0 and self.start <= linear < self.start + n


@dataclass(frozen=True)
class TpMap:
    segments: list
    rows: list
    program: str


def has_segment_table(text: str) -> bool:
    """True when the map text has at least one `start stop length name class` segment row."""
    return any(_SEG.match(line) for line in text.splitlines())


def made_by_tpmap(map_path: Path) -> bool:
    """True when TPMAP.EXE made the map: tpcompile keeps its TPMAP.LOG beside a TP 4.0 map."""
    return (Path(map_path).parent / "TPMAP.LOG").is_file()


def parse_tpmap(text: str, *, tpmap_made: bool = False, path=None) -> TpMap:
    """The map's segments and code-public name rows. `tpmap_made`: TPMAP.EXE made the map, so
    a System `@` public is expected and gives no row; in any other map it raises. `path`, when
    the caller knows it, only names the map in that error."""
    lines = text.splitlines()
    segments = []
    header_at = None
    for i, line in enumerate(lines):
        if _PUB_HEADER.match(line):
            header_at = i
            break
        m = _SEG.match(line)
        if m:
            segments.append(Segment(int(m[1], 16), int(m[2], 16), m[4], m[5], int(m[3], 16)))
    if header_at is None:
        raise TpMapError("no 'Publics by Value' section (was the map made with /GD?)")
    code = [s for s in segments if s.cls == "CODE"]
    if not code:
        raise TpMapError("segment table has no CODE segment")
    program = code[0].name

    rows = []
    prev_blank = False
    for i in range(header_at + 1, len(lines)):
        line = lines[i]
        lineno = i + 1
        if not line.strip():
            prev_blank = True
            continue
        if _PUB_HEADER.match(line):  # TP7 repeats the header
            prev_blank = False
            continue
        if prev_blank and not line[0].isspace():  # next section heading
            break
        prev_blank = False
        m = _PUB.match(line)
        if not m:
            raise TpMapError(f"line {lineno}: not a public symbol line: {line!r}")
        seg, off, name = int(m[1], 16), int(m[2], 16), m[3]
        linear = seg * 16 + off
        owner = next((s for s in segments if s.owns(linear)), None)
        if owner is None:
            raise TpMapError(f"line {lineno}: public {name} at {m[1]}:{m[2]} is outside every segment")
        if owner.cls != "CODE" or owner.name == program:
            continue
        if name == "@" and owner.name.upper() == "SYSTEM":  # TPMAP (4.0) only; see the docstring
            if not tpmap_made:
                where = f"{path}: " if path is not None else ""
                raise TpMapError(
                    f"{where}line {lineno}: System `@` at {m[1]}:{m[2]}, which only a map "
                    f"TPMAP.EXE made (TP 4.0) lists. If TPMAP made this map, keep its "
                    f"TPMAP.LOG beside it (tpmap.made_by_tpmap); if not, the row is "
                    f"unexpected and the map is not one this parser understands")
            continue
        rows.append(NameRow(f"{LOAD_SEG + seg:04x}:{off:04x}",
                            "@init" if name == "@" else name,
                            UNIT_CASE.get(owner.name.upper(), owner.name), SOURCE))
    return TpMap(segments, rows, program)
