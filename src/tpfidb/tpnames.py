"""tpnames: place System's code blocks inside a Turbo Pascal EXE, and name what can be named.

Why it exists: a TP map lists the publics of every unit except System's code, so System's
routines are anonymous in a probe EXE. The System TPU knows them by entry index and code block
(`tpu`), and SYSTEM.PAS names entry k for 7.x (`syspas`). This module finds where each TPU
block landed in the EXE, from bytes alone, so entries get addresses. It never looks at Ghidra
function starts: fidimport seeds Ghidra from this output, so using them would be circular.

Placement (`place_blocks`):
  - The linker copies a subset of System's blocks, in TPU block order, back to back with no
    padding: measured on both OVERLAP probes, the linked blocks' sizes sum exactly to the
    map's System segment length (6.0: 30/39 blocks; 7.0: 32/47). So a placement is an
    in-order subset of blocks whose concatenation fills the segment exactly.
  - A block matches at a position when every non-fixup byte equals the EXE's. Fixup bytes
    (`Block.fixups`) are masked; nothing else is tolerated. A block with `fixups is None`
    raises (the 90%-tolerance path is not implemented; `tpu` always decodes fixups).
  - Zero-size blocks are never taken: they carry no byte evidence and no entry can sit in
    one (`tpu` requires entry offset < block size).
  - TIE RULE: every matching cover is equally evidenced (all non-fixup bytes equal), so
    there is no score to break a tie. Exactly one cover is required; two or more raise
    PlacementError "ambiguous" naming two candidate block lists. Zero raise "no cover".
"""
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from .names import NameRow
from .syspas import External
from .tpmap import LOAD_SEG
from .tpu import SystemUnit

SOURCE = "syspas"
SYSTEM = "System"


class PlacementError(ValueError):
    pass


def ghidra_segment(linear_start: int) -> str:
    """Ghidra segment of a map segment starting at `linear_start` (offset 0 within it)."""
    if linear_start % 16:
        raise PlacementError(f"System segment start {linear_start:#x} is not on a paragraph")
    return f"{LOAD_SEG + linear_start // 16:04x}"


def _matches(code: bytes, mask: frozenset[int], seg: bytes, pos: int) -> bool:
    if pos + len(code) > len(seg):
        return False
    if seg[pos:pos + len(code)] == code:
        return True
    return all(i in mask or code[i] == seg[pos + i] for i in range(len(code)))


def place_blocks(unit: SystemUnit, segment: bytes) -> list[tuple[int, int]]:
    """(block index, offset in segment) for the unique in-order exact cover, in block order."""
    blocks = unit.blocks
    for b in blocks:
        if b.fixups is None:
            raise PlacementError(f"block {b.index} has no fixup list; tolerant matching is "
                                 f"not implemented")
    masks = [frozenset(b.fixups or ()) for b in blocks]
    n, total = len(blocks), len(segment)
    deepest = [0]  # furthest segment offset any partial cover reached, for the error

    @lru_cache(maxsize=None)
    def count(i: int, pos: int) -> int:
        """Number of covers (capped at 2) of segment[pos:] using blocks i.."""
        deepest[0] = max(deepest[0], pos)
        if pos == total:
            return 1
        if i == n:
            return 0
        c = count(i + 1, pos)
        b = blocks[i]
        if c < 2 and b.size and _matches(b.code, masks[i], segment, pos):
            c += count(i + 1, pos + b.size)
        return min(c, 2)

    def walk(i: int, pos: int, prefer_skip: bool) -> list[tuple[int, int]]:
        out: list[tuple[int, int]] = []
        while pos < total:
            b = blocks[i]
            can_take = (b.size and _matches(b.code, masks[i], segment, pos)
                        and count(i + 1, pos + b.size) > 0)
            can_skip = count(i + 1, pos) > 0
            if can_take and not (prefer_skip and can_skip):
                out.append((i, pos))
                pos += b.size
            i += 1
        return out

    found = count(0, 0)
    if found == 0:
        raise PlacementError(
            f"no cover: no in-order subset of the {n} TPU blocks fills the {total:#x}-byte "
            f"System segment with every non-fixup byte equal (furthest partial cover reached "
            f"segment offset {deepest[0]:#x})")
    first = walk(0, 0, prefer_skip=False)
    if found > 1:
        second = walk(0, 0, prefer_skip=True)
        raise PlacementError(
            f"ambiguous: more than one in-order block cover fills the {total:#x}-byte System "
            f"segment, e.g. blocks {[b for b, _ in first]} and {[b for b, _ in second]}")
    return first


def _entries_in(unit: SystemUnit, placement: list[tuple[int, int]]):
    at = dict(placement)
    for e in unit.entries:
        if e.block is not None and e.block in at:
            yield e, at[e.block] + e.offset


def entry_addresses(unit: SystemUnit, placement: list[tuple[int, int]],
                    seg_ghidra: str) -> dict[int, str]:
    """Entry index -> Ghidra `seg:off` for every non-dummy entry in a linked block."""
    return {e.index: f"{seg_ghidra}:{off:04x}" for e, off in _entries_in(unit, placement)}


def system_rows(unit: SystemUnit, placement: list[tuple[int, int]], seg_ghidra: str,
                externals: list[External] | None,
                dropped: list[tuple[int, str, str]] | None = None) -> list[NameRow]:
    """7.x: entry k <= len(externals) is externals[k-1]. 6.0 (no externals): no rows.

    One row per address (the names CSV feeds a one-name-per-function truth): when entries
    alias one address (7.0: WriteEnd/ReadEnd; LibEntry..InitTask 151-154, the MSDOS
    branch's {MAIN} declarations, all on a 3-byte load of 00FFh into AX that falls into entry 3), the
    LOWEST entry index wins. Each loser is appended to `dropped` as (index, name, winner).
    """
    if externals is None:
        return []
    for k, x in enumerate(externals, 1):
        if x.index != k:
            raise ValueError(f"externals out of order: position {k} has index {x.index}")
    addrs = entry_addresses(unit, placement, seg_ghidra)
    rows: list[NameRow] = []
    by_addr: dict[str, str] = {}
    for k in sorted(addrs):
        if k > len(externals):
            continue
        name = externals[k - 1].name
        if addrs[k] in by_addr:
            if dropped is not None:
                dropped.append((k, name, by_addr[addrs[k]]))
            continue
        by_addr[addrs[k]] = name
        rows.append(NameRow(addrs[k], name, SYSTEM, SOURCE))
    return rows


# --- name spelling from the version's .INT interface files ---------------------------------

_COMMENT = re.compile(r"\{.*?\}|\(\*.*?\*\)|'[^']*'", re.S)
_HEADING = re.compile(r"\b(?:procedure|function|constructor|destructor)\s+([A-Za-z_]\w*)", re.I)
_OBJECT = re.compile(r"\b([A-Za-z_]\w*)\s*=\s*object\b", re.I)
_SECTION = re.compile(r"\b(interface|implementation)\b", re.I)
_UNIT = re.compile(r"\bunit\s+([A-Za-z_]\w*)\s*;", re.I)


def unit_heading(text: str) -> str | None:
    """The unit's own spelling from its `unit X;` heading (comments ignored), or None."""
    m = _UNIT.search(_COMMENT.sub(" ", text))
    return m[1] if m else None


def interface_texts(int_dir: Path) -> dict[str, str]:
    """File stem -> interface text, for `canonical_names`, from a version's install dir.

    Reads every `*.INT`. 5.5 ships no .INT files; its interface texts are unit .DOC files
    (CRT.DOC, DOS.DOC, ...), so a `*.DOC` is read too when its `unit X;` heading names its
    own stem (case-insensitive) and no .INT has that stem. A .DOC without such a heading
    (HELPME!.DOC, or one naming another unit) is ignored. Text is decoded as latin-1.
    """
    files = sorted(p for p in int_dir.iterdir() if p.is_file())
    out = {p.stem: p.read_bytes().decode("latin-1")
           for p in files if p.suffix.upper() == ".INT"}
    have = {s.upper() for s in out}
    for p in files:
        if p.suffix.upper() != ".DOC" or p.stem.upper() in have:
            continue
        text = p.read_bytes().decode("latin-1")
        head = unit_heading(text)
        if head is not None and head.upper() == p.stem.upper():
            out[p.stem] = text
            have.add(p.stem.upper())
    return out


def interface_spellings(text: str) -> dict[str, str]:
    """UPPER name -> spelling, for routine headings and object types in the INTERFACE part."""
    code = _COMMENT.sub(" ", text)
    start = end = None
    for m in _SECTION.finditer(code):
        if m[1].lower() == "interface" and start is None:
            start = m.end()
        elif m[1].lower() == "implementation" and start is not None:
            end = m.start()
            break
    if start is None:
        return {}
    part = code[start:end]
    out: dict[str, str] = {}
    for rx in (_HEADING, _OBJECT):
        for m in rx.finditer(part):
            out.setdefault(m[1].upper(), m[1])
    return out


def canonical_names(rows: list[NameRow], int_texts: dict[str, str],
                    counts: dict[str, int] | None = None) -> list[NameRow]:
    """Respell each row's name and unit as its unit's interface text spells them
    (case-insensitive).

    `int_texts` maps a unit name (any case: the interface file's stem) to its interface text
    (interface_texts: a .INT file, or a 5.5/5.0/4.0 unit .DOC). The unit field
    takes the spelling of that file's `unit X;` heading (so 6.0's `OBJECTS` and 7.0's
    `Objects` compare equal); a heading naming a different unit raises ValueError; no file,
    or no heading, keeps the unit as it is. The name is looked up in the INTERFACE headings;
    dotted names (Type.Method) are respelled part by part and only if every part is found.
    `@init` is not looked up. No match keeps the map's spelling. If `counts` is given it
    receives respelled / unchanged / no_match / skipped (names) and units_respelled.
    """
    tables = {u.upper(): interface_spellings(t) for u, t in int_texts.items()}
    units: dict[str, str] = {}
    for u, t in int_texts.items():
        head = unit_heading(t)
        if head is None:
            continue
        if head.upper() != u.upper():
            raise ValueError(f"{u} interface text: heading names unit {head!r}, not {u!r}")
        units[u.upper()] = head
    c = {"respelled": 0, "unchanged": 0, "no_match": 0, "skipped": 0, "units_respelled": 0}
    out = []
    for r in rows:
        unit = units.get(r.unit.upper(), r.unit)
        if unit != r.unit:
            c["units_respelled"] += 1
            r = NameRow(r.address, r.name, unit, r.source)
        if r.name.startswith("@"):
            c["skipped"] += 1
            out.append(r)
            continue
        table = tables.get(r.unit.upper(), {})
        parts = [table.get(p.upper()) for p in r.name.split(".")]
        if None in parts:
            c["no_match"] += 1
            out.append(r)
            continue
        name = ".".join(parts)
        if name == r.name:
            c["unchanged"] += 1
            out.append(r)
        else:
            c["respelled"] += 1
            out.append(NameRow(r.address, name, r.unit, r.source))
    if counts is not None:
        counts.update(c)
    return out


@dataclass(frozen=True)
class EntryRow:
    index: int
    address: str
    block: int
    linked_size: int  # size of the linked block the entry sits in (== TPU block size)


def entry_rows(unit: SystemUnit, placement: list[tuple[int, int]], seg_ghidra: str) -> list[EntryRow]:
    return [EntryRow(e.index, f"{seg_ghidra}:{off:04x}", e.block, unit.blocks[e.block].size)
            for e, off in _entries_in(unit, placement)]


# --- function-start seeds for Ghidra ------------------------------------------------------

# System externals that never return: each reaches DOS function 4Ch (terminate) on every path
# and has no RET. Read from the 7.0 RTL source's real-mode (MSDOS) branch, MAIN.ASM / ERRC.ASM
# (the names are SYSTEM.PAS's, `parse_externals(text, {"MSDOS"})`; descriptions, not source):
#   HaltError (2)   MAIN.ASM: pops the caller's return address into BX:CX (the error address)
#                   and JMPs to Terminate, which runs the exit procedures, closes Input/Output,
#                   restores the saved vectors and ends with the DOS terminate call (function 4Ch). No RET.
#   HaltTurbo (3)   MAIN.ASM: clears BX:CX and falls through into Terminate (above).
#   Overflow (10)   ERRC.ASM: loads run-time error 215 and jumps to HaltError.
#   RangeError (13) ERRC.ASM: loads run-time error 201 and jumps to HaltError.
#   LibEntry, LibExit, LibExitProc, InitTask (151-154)  MAIN.ASM, real mode: dummy labels on
#                   the Ctrl-C handler's load of exit code 255, which falls through into HaltTurbo.
#                   They alias one address (the names CSV keeps LibEntry); all four are listed
#                   so the set does not depend on which alias wins.
# Rejected: InOutCheck, RangeCheck, StackCheck (RETF on the no-error path, JMP HaltError
# only on error); NewPtr, DisposePtr, MethodCheck (same shape); InitEM87 (JMPs to HaltTurbo
# only when no 8087 and no emulator, else returns via Init8087). `Halt` and `RunError` are the
# Pascal-level names of HaltTurbo/HaltError: they are not SYSTEM.PAS externals, so a names CSV
# never carries them. Internal error stubs (RRangeError, ROverflow, RDivZero in F48H) are
# not externals and get no name, so they cannot be selected by name here. Terminate
# (entry 157, MAIN.ASM: the common tail of HaltError/HaltTurbo, ending in the DOS exit call)
# never returns. Since the reviewed 7.x RTL rows (data/inputs/hand-names-7x.csv, source rtl) it
# HAS a name in 7.x names CSVs, but it is deliberately not in this set (the set was
# left unchanged), so its seed stays plain (noreturn=0). Nothing CALLs it (HaltError JMPs,
# HaltTurbo falls in), so the missing flag changes no caller's flow.
NORETURN_NAMES = frozenset({"HaltError", "HaltTurbo", "Overflow", "RangeError",
                            "LibEntry", "LibExit", "LibExitProc", "InitTask"})


@dataclass(frozen=True)
class SeedRow:
    address: str
    noreturn: int  # 1 = flag the function no-return before analysis


def seed_rows(entries: list[EntryRow], rows: list[NameRow],
              extra: list[str] = ()) -> list[SeedRow]:
    """One seed per distinct placed entry address, plus each `extra` address (the applied
    `rtlsrc` rows), sorted by address.

    noreturn is 1 when a System row of the names CSV at that address is in NORETURN_NAMES
    (rows of other units never flag: a program may spell a routine `Halt` too).
    """
    flag: dict[str, int] = {e.address: 0 for e in entries}
    for a in extra:
        flag.setdefault(a, 0)
    for r in rows:
        if r.unit == SYSTEM and r.address in flag and r.name in NORETURN_NAMES:
            flag[r.address] = 1
    return [SeedRow(a, flag[a]) for a in sorted(flag)]


# --- reviewed RTL-source rows (`--rtlsrc`) ------------------------------------------------

RTLSRC = "rtlsrc"
FIDTWIN = "fidtwin"


NO_START = "no function start (no call target)"
STORED_NO_OFFSET = "stored offset, but the RTL source takes no OFFSET of it"
SETVEC_NO_SOURCE = "set-vector target, but the RTL source hands it to DOS for no such vector"
_NEAR_DIRECT = re.compile(r"^0X([0-9A-F]+)$")


def near_call_targets(code: bytes, starts) -> set[int]:
    """Offsets in `code` (one code segment, offset 0 = segment start) that a direct near CALL
    inside `code` targets. The segment is decoded with rtlalign.disasm (the host ndisasm, as
    the aligner uses it) one span at a time, from offset 0 and from each known start in
    `starts` to the next, so data between routines desynchronises at most one span. Only
    `CALL 0x<target>` counts (not far, indirect or jump targets): the starts Ghidra's own
    analysis makes on a target with no seeds."""
    from .rtlalign import disasm
    cuts = sorted({0, *(s for s in starts if 0 <= s < len(code))})
    out: set[int] = set()
    for a, b in zip(cuts, cuts[1:] + [len(code)]):
        for d in disasm(code[a:b], a):
            if d.mnemonic != "CALL":
                continue
            m = _NEAR_DIRECT.match(d.operands.strip().upper())
            if m is not None and int(m[1], 16) < len(code):
                out.add(int(m[1], 16))
    return out


# --- stored-offset targets ------------------------------------------------------------------
#
# Some RTL routines are never CALLed: their offset is stored, with the code segment, into a
# far-pointer field (a text-file record's open, in-out, flush and close procedures, the
# HeapError variable) and they run only through it. `stored_far_targets` finds them from bytes:
# a far pointer to the segment itself written to memory as two words, offset word then
# segment word at +2 (`MOV mem,x` / `MOV mem+2,y`, or two STOSWs with only the segment load
# between them), where the segment word is CS or an immediate whose MZ relocation item gives
# this segment's own paragraph, and the offset word is an unrelocated 16-bit immediate, either
# written directly or carried in a register from a `MOV reg,imm16`. Registers are followed
# by a small forward data-flow pass over one decode span (from a known start to the next),
# path-merged at jumps inside the span; any instruction not in _KNOWN_WRITES (an INT, a CALL,
# a string or multiply instruction, ...) forgets every register, so a value is only ever
# carried where the code shows it unchanged. A handler passed to DOS in DX is not a store and
# is not found.

_REG16 = ("AX", "CX", "DX", "BX", "SP", "BP", "SI", "DI")
_REG_OF = {r: r for r in _REG16} | {"AL": "AX", "AH": "AX", "CL": "CX", "CH": "CX",
                                    "DL": "DX", "DH": "DX", "BL": "BX", "BH": "BX"}
# a 32-bit register (66h prefix): a write forgets its 16-bit register, a read carries nothing
_REG32 = {"E" + r: r for r in _REG16}
# mnemonics whose only register write is their first operand (none for CMP/TEST/PUSH/jumps)
_KNOWN_WRITES = {"MOV", "ADD", "SUB", "ADC", "SBB", "AND", "OR", "XOR", "INC", "DEC", "NEG",
                 "NOT", "SHL", "SHR", "SAL", "SAR", "ROL", "ROR", "RCL", "RCR", "LEA"}
_NO_WRITES = {"CMP", "TEST", "PUSH", "CLD", "STD", "CLC", "STC", "CMC", "CLI", "STI", "NOP"}
_SEGVAL = "SEG"   # abstract value: this segment's own paragraph (CS, or SEG <own label>)
_JUMP = re.compile(r"^(?:SHORT |NEAR )?0X([0-9A-F]+)$")
_MEM = re.compile(r"^(?:(?:BYTE|WORD|DWORD) )?\[(?:[CDES]S:)?([^\]]+)\]$")


def _mem_key(operand: str) -> tuple[frozenset, int] | None:
    """(base registers, displacement) of a memory operand as ndisasm writes it, else None."""
    m = _MEM.match(operand.strip().upper())
    if m is None:
        return None
    regs, disp = set(), 0
    for sign, tok in re.findall(r"([+-]?)([^+-]+)", m[1].replace(" ", "")):
        if tok in _REG16:
            regs.add(tok)
        else:
            try:
                v = int(tok, 0)
            except ValueError:
                return None
            disp += -v if sign == "-" else v
    return frozenset(regs), disp & 0xFFFF


def stored_far_targets(code: bytes, starts, own_para: int, relocs=frozenset()) -> set[int]:
    """Offsets in `code` (one code segment, offset 0 = segment start) stored to memory as the
    offset half of a far pointer to this same segment (see the section comment). `starts` cut
    the decode spans as in `near_call_targets`; `own_para` is the segment's paragraph in the
    load image (its unrelocated `SEG` immediate) and `relocs` the offsets in `code` where an
    MZ relocation item points."""
    out: set[int] = set()
    for dis in _spans(code, starts):
        out |= _span_stores(dis, code, own_para, relocs)
    return {t for t in out if 0 <= t < len(code)}


def ordered_stored_targets(code: bytes, starts, own_para: int, relocs,
                           span: tuple[int, int]) -> list[int]:
    """The distinct `stored_far_targets` whose store instruction lies in `span` (start
    inclusive, end exclusive), ordered by the address of their first store there; targets
    first stored by the same instruction (a register carrying several values) are ordered by
    offset. A target stored again later counts once. The store ordinal of a relation
    (relations.Relation) counts in this list."""
    first: dict[int, int] = {}
    for dis in _spans(code, starts):
        flow = _span_flow(dis, code, own_para, relocs)
        for at, targets in _store_sites(dis, flow.stores):
            if span[0] <= at < span[1]:
                for t in targets:
                    if 0 <= t < len(code) and (t not in first or at < first[t]):
                        first[t] = at
    return sorted(first, key=lambda t: (first[t], t))


# --- set-vector targets -----------------------------------------------------------------------
#
# The runtime installs its interrupt handlers through DOS: DX = the handler's offset, AH = 25h
# (set interrupt vector), AL = the vector, DS = the handler's segment, then INT 21h. A handler
# installed so is never CALLed. `setvec_targets` finds them with the same data-flow pass as the
# stored-offset rule, run with segment tracking: PUSH/POP through a small value stack, DS from
# `POP DS` or `MOV DS,reg`, AL/AH halves of AX, and an INT 21h of function 25h, which changes no
# register, does not forget them. A target counts only where DS is known to be this segment.

_DOS_SETVEC = 0x25
_HALVES = {"AX": ("AL", "AH"), "BX": ("BL", "BH"), "CX": ("CL", "CH"), "DX": ("DL", "DH")}
_STK = "_STK"   # state key: tuple of pushed values (frozenset | None), top last


def setvec_targets(code: bytes, starts, own_para: int, relocs=frozenset()) -> dict[int, set[int]]:
    """{interrupt vector: offsets in `code`} for every INT 21h in `code` (decode spans as in
    `stored_far_targets`) where AX holds one known value with AH = 25h (DOS set vector, AL =
    the vector), DX holds exactly one unrelocated immediate (the handler offset) and DS is known to be
    this segment (`PUSH CS; POP DS`, or `MOV DS,reg` with reg = CS). A value loaded from a
    register the pass does not know, a relocated DX, or DS not shown equal to CS gives
    nothing."""
    out: dict[int, set[int]] = {}
    for _, vec, targets in setvec_sites(code, starts, own_para, relocs):
        out.setdefault(vec, set()).update(targets)
    return out


def setvec_sites(code: bytes, starts, own_para: int, relocs=frozenset()) \
        -> list[tuple[int, int, set[int]]]:
    """(INT 21h offset, vector, handler offsets) for every set-vector site of the
    `setvec_targets` rule, in address order. A consumer that needs one installer's sites
    filters on the INT's offset."""
    out: list[tuple[int, int, set[int]]] = []
    for dis in _spans(code, starts):
        flow = _span_flow(dis, code, own_para, relocs, segs=True)
        for i, st in flow.ints:
            ax, dx = st.get("AX"), st.get("DX")
            if st.get("DS") != frozenset({_SEGVAL}) or not ax or len(ax) != 1 or not dx \
                    or len(dx) != 1:
                continue
            (v,) = ax
            if not isinstance(v, int) or v >> 8 != _DOS_SETVEC:
                continue
            if not all(isinstance(t, int) for t in dx):
                continue
            hit = {t for t in dx if 0 <= t < len(code)}
            if hit:
                out.append((dis[i].offset, v & 0xFF, hit))
    return sorted(out, key=lambda x: x[0])


def _spans(code: bytes, starts):
    """The decode spans of `code`: one disassembly from offset 0 and from each start in
    `starts` to the next."""
    from .rtlalign import disasm
    cuts = sorted({0, *(s for s in starts if 0 <= s < len(code))})
    for a, b in zip(cuts, cuts[1:] + [len(code)]):
        yield disasm(code[a:b], a)


def _imm_value(d, code: bytes, own_para: int, relocs):
    """The abstract value of a 16-bit immediate ending instruction `d`: an int (unrelocated),
    _SEGVAL (relocated to this segment's own paragraph) or None (relocated elsewhere)."""
    at = d.offset + d.length - 2
    v = code[at] | code[at + 1] << 8
    if at in relocs:
        return _SEGVAL if v == own_para else None
    return v


def _kill(st: dict, reg: str) -> None:
    """Forget a 16-bit register and its byte halves; a write to SP also forgets the tracked
    stack (segment tracking), since the pushed values no longer line up with POPs."""
    st.pop(reg, None)
    if reg == "SP":
        st.pop(_STK, None)
    for h in _HALVES.get(reg, ()):
        st.pop(h, None)


def _set_half(st: dict, half: str, val: int) -> None:
    """Byte register `half` := the constant `val` (segment tracking only). A register is held
    either whole (key AX) or as known halves (keys AL/AH), never both, so a join can never pair
    a half from one write with a whole from another: a known whole is updated in place; else
    the half is kept alone until the other half is known too, when both fold into the whole."""
    reg = _REG_OF[half]
    lo, hi = _HALVES[reg]
    whole = st.get(reg)
    if whole and all(isinstance(v, int) for v in whole):
        st[reg] = frozenset((v & 0xFF00) | val if half == lo else (v & 0xFF) | val << 8
                            for v in whole)
        st.pop(lo, None)
        st.pop(hi, None)
        return
    other = st.get(hi if half == lo else lo)
    _kill(st, reg)
    if other is None:
        st[half] = frozenset({val})
        return
    los, his = (frozenset({val}), other) if half == lo else (other, frozenset({val}))
    st[reg] = frozenset(h << 8 | lo_v for h in his for lo_v in los)


class _Flow:
    __slots__ = ("stores", "ints")

    def __init__(self, stores, ints):
        self.stores = stores   # instruction index -> (mem key | "STOS", values)
        self.ints = ints       # [(instruction index, state before)] at INT 21h (segs only)


def _span_stores(dis, code: bytes, own_para: int, relocs) -> set[int]:
    out: set[int] = set()
    for _, targets in _store_sites(dis, _span_flow(dis, code, own_para, relocs).stores):
        out |= targets
    return out


def _span_flow(dis, code: bytes, own_para: int, relocs, segs: bool = False) -> _Flow:
    """The forward data-flow pass over one decode span (see the section comments). `segs`
    adds the segment tracking of the set-vector rule; without it the pass is the stored-offset
    rule's, unchanged (POP and every INT forget all registers)."""
    idx = {d.offset: i for i, d in enumerate(dis)}
    n = len(dis)
    states: list[dict | None] = [None] * n   # register -> frozenset of values, at entry
    stores: dict[int, tuple] = {}            # instruction index -> (mem key | "STOS", values)
    ints: list[tuple[int, dict]] = []
    work: list[int] = []
    guard = 0
    first = 0
    while True:
        if not work:
            # code no flow reaches yet (the span start, or after a return or a jump):
            # a new entry with nothing known
            while first < n and states[first] is not None:
                first += 1
            if first == n:
                break
            states[first] = {}
            work.append(first)
            continue
        guard += 1
        if guard > 50 * n + 100:
            raise ValueError("stored_far_targets: data-flow pass did not converge")
        i = work.pop()
        st = dict(states[i])
        d = dis[i]
        mn = d.mnemonic
        ops = [o.strip() for o in d.operands.split(",")] if d.operands else []
        dst = ops[0].upper() if ops else ""
        src = ops[1].upper() if len(ops) > 1 else ""
        nxt: list[int] = []
        terminal = False
        if mn == "MOV" and len(ops) == 2:
            mem = _mem_key(ops[0])
            half = dst in _REG_OF and dst not in _REG16
            if segs and half and _is_imm(src):
                _set_half(st, dst, code[d.offset + d.length - 1])
                val = None
                mem = None
                dst = ""
            elif dst.startswith("BYTE") or half:
                val = None
            elif src == "CS":
                val = frozenset({_SEGVAL})
            elif src in _REG16:
                val = st.get(src)
            elif (src in _REG_OF or src in _REG32 or src.startswith("[") or "[" in src
                  or src in ("DS", "ES", "SS")):
                val = None
            else:
                v = _imm_value(d, code, own_para, relocs) if d.length >= 3 else None
                val = None if v is None else frozenset({v})
            if mem is not None:
                stores[i] = (mem, val)
            elif segs and dst in ("DS", "ES"):
                if val is None:
                    st.pop(dst, None)
                else:
                    st[dst] = val
            elif dst in _REG16:
                _kill(st, dst)
                if val is not None:
                    st[dst] = val
            elif dst in _REG_OF:
                _kill(st, _REG_OF[dst])
            elif dst in _REG32:
                _kill(st, _REG32[dst])
        elif mn == "STOSW":
            stores[i] = ("STOS", st.get("AX"))
            st.pop("DI", None)
        elif mn in _KNOWN_WRITES:
            if dst in _REG_OF:
                _kill(st, _REG_OF[dst])
            elif dst in _REG32:
                _kill(st, _REG32[dst])
        elif segs and mn == "PUSH":
            if dst == "CS":
                v = frozenset({_SEGVAL})
            elif dst in _REG16 or dst in ("DS", "ES", "SS"):
                v = st.get(dst)
            else:
                v = None
            st[_STK] = st.get(_STK, ()) + (v,)
        elif mn in _NO_WRITES:
            pass
        elif segs and mn == "POP" and (dst in _REG16 or dst in ("DS", "ES")):
            stk = st.get(_STK)
            v = None
            if stk:
                v = stk[-1]
                st[_STK] = stk[:-1]
            else:
                st.pop(_STK, None)
            _kill(st, dst)
            if v is not None:
                st[dst] = v
        elif segs and mn == "INT":
            if d.operands.strip().lower() == "0x21":
                ints.append((i, dict(st)))
            ax = st.get("AX")
            if not (d.operands.strip().lower() == "0x21" and ax
                    and all(isinstance(v, int) and v >> 8 == _DOS_SETVEC for v in ax)):
                st = {}
        elif mn.startswith("J"):
            m = _JUMP.match(d.operands.strip().upper())
            if m is not None and int(m[1], 16) in idx:
                nxt.append(idx[int(m[1], 16)])
            if mn == "JMP":
                terminal = True
        elif mn in ("RET", "RETF", "IRET"):
            terminal = True
        else:
            st = {}
        if not terminal and i + 1 < n:
            nxt.append(i + 1)
        for j in nxt:
            old = states[j]
            if old is None:
                states[j] = dict(st)
                work.append(j)
                continue
            merged = {r: old[r] | st[r] for r in old.keys() & st.keys() if r != _STK}
            if _STK in old and old.get(_STK) == st.get(_STK):
                merged[_STK] = old[_STK]
            if merged != old:
                states[j] = merged
                work.append(j)
    # an INT visited on several passes: keep its state at the fixed point (the last visit)
    last: dict[int, dict] = {}
    for i, st in ints:
        last[i] = st
    return _Flow(stores, sorted(last.items()))


def _is_imm(operand: str) -> bool:
    return operand not in _REG_OF and operand not in ("CS", "DS", "ES", "SS") \
        and "[" not in operand and operand != ""


def _store_sites(dis, stores) -> list[tuple[int, set[int]]]:
    """(store instruction offset, targets) for every far-pointer store of the section rule."""
    n = len(dis)
    out: list[tuple[int, set[int]]] = []
    for i, (key, val) in sorted(stores.items()):
        if not val or _SEGVAL in val:
            continue
        if key == "STOS":
            # STOSW, at most one non-store instruction loading AX, STOSW of the segment
            for j in (i + 1, i + 2):
                if j < n and j in stores:
                    k2, v2 = stores[j]
                    if k2 == "STOS" and v2 == frozenset({_SEGVAL}):
                        out.append((dis[i].offset, {v for v in val if isinstance(v, int)}))
                    break
            continue
        if i + 1 in stores:
            k2, v2 = stores[i + 1]
            if (k2 != "STOS" and v2 == frozenset({_SEGVAL}) and k2[0] == key[0]
                    and k2[1] == (key[1] + 2) & 0xFFFF):
                out.append((dis[i].offset, {v for v in val if isinstance(v, int)}))
    return out


def rtlsrc_rows(rows, unit: SystemUnit, placement: list[tuple[int, int]], seg_ghidra: str,
                crt: tuple[str, int] | None, crt_unit: str, taken: list[NameRow],
                skipped: list[str], entry_addrs: set[str] = frozenset(),
                call_targets=None, seeded: list[NameRow] | None = None,
                stored_targets=None, offset_names=None,
                stored_seeded: list[NameRow] | None = None,
                setvec_targets=None, setvec_names=None,
                setvec_seeded: list[NameRow] | None = None) -> list[NameRow]:
    """Names CSV rows for the REVIEWED rows of a data/inputs/rtl-names-<slug>.csv
    (`srcnames.reviewed`; pending rows name nothing), source `rtlsrc`.

    System: the full-link address lies in TPU block b (tiers.full_link_addresses' layout);
    its EXE address is the block's placed offset + (full-link - block's full-link start). A
    row whose block this EXE does not link is skipped. The row's unit_len must equal the
    TPU's total code size (else ValueError: the CSV is another version's).
    Crt: `crt` = (Ghidra segment, length) of the EXE's Crt CODE segment, or None; the rows
    apply at segment:offset only when the length equals their unit_len, else every Crt row
    is skipped. `crt_unit` is the unit spelling of the EXE's Crt rows.
    A row on an address `taken` already names: the same name is dropped (skipped, as a
    duplicate); another name raises ValueError, and so does a name the unit already has at
    another address (one name, one routine).
    FUNCTION-START RULE (a target gets no
    seeds, so the library must bound functions as Ghidra's analysis does there): a row is
    applied only where a function starts anyway. At a placed entry address (`entry_addrs`,
    already seeded) it is named without a new seed; at a near CALL target it is named and
    appended to `seeded`; anywhere else it is skipped with reason NO_START. `call_targets`
    is called once with the candidate addresses (Ghidra `seg:off`) and returns the set of
    call-target addresses; None means no call targets.
    STORED-OFFSET RULE: a routine reached only through a far pointer
    stored in memory is a function start too. `stored_targets` (like `call_targets`; None
    means none) returns the candidate addresses that `stored_far_targets` finds; a row there
    is named and seeded (appended to `seeded` and to `stored_seeded`) only when `offset_names`
    (rtlsrc.offset_operands: the RTL source's `OFFSET <label>` operands, by UPPER label) holds
    its name, so both the bytes and the source say the label's offset is taken; a stored
    target the source never takes the OFFSET of is skipped with reason STORED_NO_OFFSET. A row
    that is also a call target counts as a call target.
    SET-VECTOR RULE: a routine handed to DOS as an interrupt handler is a
    function start too. `setvec_targets` (None means none) is called with the candidate
    addresses and returns {address: vectors} from `setvec_sites`; a row there is named and
    seeded (appended to `seeded` and `setvec_seeded`) only when `setvec_names`
    (rtlsrc.setvec_operands, by UPPER label) gives the label a vector the bytes set it for;
    otherwise it is skipped with reason SETVEC_NO_SOURCE. The stored-offset rule is tried
    first.
    Skipped rows are appended to `skipped` as `<unit>.<name> (<reason>)`, in row order.
    """
    starts, pos = [], 0
    for b in unit.blocks:
        starts.append(pos)
        pos += b.size
    at = dict(placement)
    by_addr = {r.address: r for r in taken}
    by_name = {(r.unit.upper(), r.name): r for r in taken}
    cand: list[tuple] = []
    for s in rows:
        off = int(s.address.split(":")[1], 16)
        if s.unit == SYSTEM:
            if int(s.unit_len, 16) != pos:
                raise ValueError(f"{_kind(s)} row System.{s.name}: unit_len {s.unit_len} is not "
                                 f"this TPU's System code size {pos:04x}")
            blk = next((b.index for b in unit.blocks
                        if b.size and starts[b.index] <= off < starts[b.index] + b.size), None)
            if blk is None:
                raise ValueError(f"{_kind(s)} row System.{s.name}: {s.address} is in no block")
            if blk not in at:
                cand.append((s, None, None, f"block {blk} not linked"))
                continue
            cand.append((s, f"{seg_ghidra}:{at[blk] + off - starts[blk]:04x}", SYSTEM, None))
        else:
            if crt is None:
                cand.append((s, None, None, "no Crt segment"))
                continue
            if crt[1] != int(s.unit_len, 16):
                cand.append((s, None, None, f"Crt segment is {crt[1]:04x} bytes, the rows "
                                            f"are for {int(s.unit_len, 16):04x}"))
                continue
            cand.append((s, f"{crt[0]}:{off:04x}", crt_unit, None))
    targets = (call_targets([c[1] for c in cand if c[1] is not None])
               if call_targets is not None else set())
    stored = (stored_targets([c[1] for c in cand if c[1] is not None])
              if stored_targets is not None else set())
    offset_names = offset_names or {}
    setvecs = (setvec_targets([c[1] for c in cand if c[1] is not None])
               if setvec_targets is not None else {})
    setvec_names = setvec_names or {}
    out: list[NameRow] = []
    for s, addr, name_unit, why in cand:
        if addr is None:
            skipped.append(f"{s.unit}.{s.name} ({why})")
            continue
        old = by_addr.get(addr)
        if old is not None:
            if old.name != s.name:
                raise ValueError(f"{_kind(s)} row {s.unit}.{s.name} lands on {addr}, which the "
                                 f"{old.source} row names {old.unit}.{old.name}")
            skipped.append(f"{s.unit}.{s.name} (duplicate of the {old.source} row at {addr})")
            continue
        twin = by_name.get((name_unit.upper(), s.name))
        if twin is not None:
            raise ValueError(f"{_kind(s)} row {s.unit}.{s.name} lands on {addr}, but the "
                             f"{twin.source} row at {twin.address} already names it")
        by_store = by_setvec = False
        if addr not in entry_addrs and addr not in targets:
            vecs = setvecs.get(addr, set())
            src_vecs = {v for v, _ in setvec_names.get(s.name.upper(), [])}
            if addr in stored and s.name.upper() in offset_names:
                by_store = True
            elif vecs & src_vecs:
                by_setvec = True
            elif addr in stored:
                skipped.append(f"{s.unit}.{s.name} ({STORED_NO_OFFSET})")
                continue
            elif vecs:
                skipped.append(f"{s.unit}.{s.name} ({SETVEC_NO_SOURCE})")
                continue
            else:
                skipped.append(f"{s.unit}.{s.name} ({NO_START})")
                continue
        row = NameRow(addr, s.name, name_unit, _kind(s))
        by_addr[addr] = row
        by_name[(name_unit.upper(), s.name)] = row
        out.append(row)
        if addr not in entry_addrs and seeded is not None:
            seeded.append(row)
        if by_store and stored_seeded is not None:
            stored_seeded.append(row)
        if by_setvec and setvec_seeded is not None:
            setvec_seeded.append(row)
    return out


def _kind(s) -> str:
    """The source a SrcRow names with: `fidtwin` for a FID hash-twin row (srcnames.read_twin_rows
    gives it `where` FIDHASH:<hash>), else `rtlsrc`. Also names the row in error messages."""
    return FIDTWIN if s.where.startswith("FIDHASH:") else RTLSRC


def containing_name(row: NameRow, names: list[NameRow], entries: list[EntryRow]) -> str:
    """The routine an rtlsrc row lies in: the nearest named row or placed entry at or before
    it in its segment (`entry <k>` for an unnamed entry), for the seeds report."""
    seg, off = row.address.split(":")
    off_i = int(off, 16)
    best: tuple[int, str] | None = None
    cands = [(r.address, r.name) for r in names if r.unit == row.unit and r.source != RTLSRC]
    named_at = {r.address: r.name for r in names if r.source != RTLSRC}
    if row.unit == SYSTEM:
        cands += [(e.address, named_at.get(e.address, f"entry {e.index}")) for e in entries]
    for a, n in cands:
        s, o = a.split(":")
        o_i = int(o, 16)
        if s == seg and o_i <= off_i and (best is None or o_i > best[0]):
            best = (o_i, n)
    return best[1] if best is not None else "nothing"
