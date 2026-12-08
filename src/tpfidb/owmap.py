"""Parse an Open Watcom linker map (wlink `option map`) into NameRow rows.

Observed format (wlink 2.0 beta, DOS target; see tests/fixtures/owlib/PROBE.MAP):

  * A `Segments` table lists `name class group seg:off size`. Symbols in the memory map
    are CODE if their address falls inside a segment whose class is CODE.
  * The `Address  Symbol` section is grouped by `Module: OBJ(OBJ)` lines; each symbol line
    is `SSSS:OOOO[*+]  NAME` and belongs to the most recent Module line. That is how a
    symbol is tied to its object. `*` = unreferenced, `+` = referenced only locally; both
    markers are stripped.
  * Members of a library print as `Module: <path>/NAME.lib(member)`. Our fixture library is
    `owlib.lib` (members `lib_a__a_add.c`, ...); the C runtime is `clibl.lib`. Rows from a
    library whose base name is in `own_libs` (default `("owlib.lib",)`) are kept, and
    `unit_of` gets the MEMBER name. Rows from any other library are EXCLUDED, so a FidDb
    built from these rows holds only the fixture's own units. Plain objects
    (`held.o(held.o)`) are kept, and `unit_of` gets the object base name.

Decoration: for the default Watcom register calling convention, wlink prints the C name
with one trailing underscore (`a_add_`). `NameRow.name` is the UNDECORATED source name:
exactly one trailing `_` is removed. Names without a trailing `_` (e.g. data, or
`__cdecl` names with a leading underscore) are kept as printed. Only the default
convention is exercised by the fixture; cdecl/pascal decoration is untested.

unit_of: called with the object base name or library member name as the map prints it
(`held.o`, `lib_a__a_add.c`) and returns the unit. The default drops the extension and
anything from `__` on (`held`, `lib_a`): the fixture names one-function objects
`<unit>__<function>`.

Addresses: the map's segment values are relative to the load module (code starts at
0000). Ghidra's MZ loader places the load module at segment 0x1000, so we emit
`load_seg + seg : off`, e.g. map `0000:00df` -> `1000:00df`. MEASURED in Task 6 on
PROBE.EXE: Ghidra's entry point is 1000:036e and the map's is 0000:036e (offset exactly
0x1000); `main_` (map 0000:0000) is a Ghidra function at 1000:0000, and `a_add_`
(0000:00df, 3 bytes) at 1000:00df. All 13 owmap rows land on functions that auto-analysis
already found: test_apply_probe_names asserts created == 0 for every ledger row (a wrong
load_seg would make ApplyNames create functions at wrong addresses and fail it). `load_seg` stays a keyword parameter for other images.
Note the map's symbol address is authoritative, not the Segments table: `a_classify_` is
listed at segment start 0107 but its symbol (and Ghidra's function) is at 011b.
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
    stem = obj.rsplit(".", 1)[0] if "." in obj else obj
    return stem.split("__", 1)[0]


def parse_map(
    map_text: str,
    unit_of: Callable[[str], str] = _default_unit_of,
    *,
    load_seg: int = 0x1000,
    own_libs: tuple[str, ...] = ("owlib.lib",),
) -> list[NameRow]:
    code: list[tuple[int, int, int]] = []  # (seg, start, end) of CODE segments
    rows: list[NameRow] = []
    module: str | None = None  # object base name; None while inside a library module

    for line in map_text.splitlines():
        m = _MODULE.match(line)
        if m:
            path = m.group("path").replace("\\", "/").rsplit("/", 1)[-1]
            if path.lower().endswith((".lib", ".a")):
                # library member: ours (named in own_libs) -> unit from member; else excluded
                module = m.group("member") if path.lower() in own_libs else None
            else:
                module = path or m.group("member")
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
