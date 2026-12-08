"""Parse an Open Watcom linker map (wlink `option map`) into NameRow rows.

Observed format (wlink 2.0 beta, DOS target; see tests/fixtures/owlib/PROBE.MAP):

  * A `Segments` table lists `name class group seg:off size`. Symbols in the memory map
    are CODE if their address falls inside a segment whose class is CODE.
  * The `Address  Symbol` section is grouped by `Module: OBJ(OBJ)` lines; each symbol line
    is `SSSS:OOOO[*+]  NAME` and belongs to the most recent Module line. That is how a
    symbol is tied to its object. `*` = unreferenced, `+` = referenced only locally; both
    markers are stripped.
  * C runtime modules are printed as `Module: <path>/clibl.lib(member)`. Their rows are
    EXCLUDED (the container is a library, not one of our objects), so a FidDb built from
    these rows holds only the fixture's own units.

Decoration: for the default Watcom register calling convention, wlink prints the C name
with one trailing underscore (`a_add_`). `NameRow.name` is the UNDECORATED source name:
exactly one trailing `_` is removed. Names without a trailing `_` (e.g. data, or
`__cdecl` names with a leading underscore) are kept as printed. Only the default
convention is exercised by the fixture; cdecl/pascal decoration is untested.

unit_of: called with the object file's base name as the map prints it (`lib_a.o`) and
returns the unit. The default is the stem (`lib_a`).

Addresses: the map's segment values are relative to the load module (code starts at
0000). Ghidra's MZ loader places the load module at a base segment; we ASSUME 0x1000
(the Ghidra default for a DOS MZ image) and emit `load_seg + seg : off`, e.g. map
`0000:00b9` -> `1000:00b9`. This is UNVERIFIED until the Task 6 Ghidra import; it is a
keyword parameter (`load_seg`) so it can be corrected without a signature change.
"""
import re
from collections.abc import Callable

from .names import NameRow

_SEG = re.compile(
    r"^(?P<name>\S+)\s+(?P<cls>\S+)\s+(?P<grp>\S+)\s+"
    r"(?P<seg>[0-9a-f]{4}):(?P<off>[0-9a-f]{4})\s+(?P<size>[0-9a-f]{8})\s*$"
)
_MODULE = re.compile(r"^Module:\s+(?P<path>.*?)\((?P<member>[^()]*)\)\s*$")
_SYMBOL = re.compile(
    r"^(?P<seg>[0-9a-f]{4}):(?P<off>[0-9a-f]{4})[*+]?\s+(?P<name>\S+)\s*$"
)


def _default_unit_of(obj: str) -> str:
    return obj.rsplit(".", 1)[0] if "." in obj else obj


def parse_map(
    map_text: str,
    unit_of: Callable[[str], str] = _default_unit_of,
    *,
    load_seg: int = 0x1000,
) -> list[NameRow]:
    code: list[tuple[int, int, int]] = []  # (seg, start, end) of CODE segments
    rows: list[NameRow] = []
    module: str | None = None  # object base name; None while inside a library module

    for line in map_text.splitlines():
        m = _MODULE.match(line)
        if m:
            path = m.group("path")
            if path.lower().endswith((".lib", ".a")):
                module = None  # library member (C runtime): excluded
            else:
                module = (path or m.group("member")).replace("\\", "/").rsplit("/", 1)[-1]
            continue
        m = _SYMBOL.match(line)
        if m and module is not None:
            seg, off = int(m.group("seg"), 16), int(m.group("off"), 16)
            if not any(s == seg and a <= off < e for s, a, e in code):
                continue  # data symbol
            name = m.group("name")
            if name.endswith("_"):
                name = name[:-1]
            rows.append(
                NameRow(f"{load_seg + seg:04x}:{off:04x}", name, unit_of(module), "owmap")
            )
            continue
        m = _SEG.match(line)
        if m and m.group("cls") == "CODE":
            seg, off = int(m.group("seg"), 16), int(m.group("off"), 16)
            code.append((seg, off, off + int(m.group("size"), 16)))
    return rows
