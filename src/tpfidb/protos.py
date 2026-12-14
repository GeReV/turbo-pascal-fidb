"""protos: typed prototype rows for the runtime routines the FidDb names.

Why it exists: a FidDb gives a matched routine its name only. Its parameters, return value
and calling convention are in Borland's interface texts (unit `.INT`, 5.5 `.DOC`, else the
version's own unit `.PAS`, else the RTL `.PAS`) and in the RTL assembly source (`ARG`/`ENTRY`/`EXIT`, and the `; In`/`; Out`/`; Uses`
comment blocks). This module turns them into one prototype row per FID name. Later tasks
review the rows, validate them against the code and build the `.gdt` and the sidecar.

Row cells (`PROTO_HEADER`):
- `kind`: `pascal_far` | `pascal_near` | `register` | `unknown` (only on a `hand` row whose
  kind no source gives).
- `params`: `;`-joined `name:type:location` in Pascal (declaration) order. `location` is
  `stack+<n>` (offset from SP at entry: the return address is at 0, so a far routine's last
  parameter is at +4 and a near one's at +2), or a register list such as `DX:BX:AX`. A
  location may contain `:`, so a reader splits each item at its first two `:` only.
- `returns`: `type:location`, or empty.
- `flags_out`, `clobbers`: `;`-joined flag / register names.
- `source`: `FILE:line` (an interface heading, the first `ARG` line, or the first line of the
  comment block); empty when nothing was found.
- `source_kind`: `pas_interface` | `pas_interface_carried` (another release's interface
  text, `CARRY`) | `asm_arg` | `asm_comment` | `hand`.

Types are fixed-width names: `uint8 int8 char bool8 uint16 int16 bool16 int32 uint32 bool32
Real48 float32 float64 float80 comp64`, `pstr[N]` (a length-prefixed string of N bytes in
all), `TextRec`, `FileRec`, `ptr(T)` (a 4-byte far pointer to T; `ptr(void)` for `Pointer`),
and for ASM `ARG`s of a count above 1, `T[n]`. **A `var` parameter, a `const` parameter over
4 bytes and a value parameter over 4 bytes are passed as a far pointer and typed `ptr(T)`:
`ptr(...)` is how the table marks a by-reference parameter.** ASM types are by width
(`DWORD` is `uint32`), with two far-pointer rules, both giving the bare `ptr` (the ASM states
no pointee): a count-1 `DWORD` `ARG` is `ptr` when an LES or LDS inside the routine's own
span (`_span`) loads it by name or frame slot, or reads its `.ofs` / `.seg` half, also
inside a frameless near helper the routine calls, which reads the routine's frame
(`pointer_args`); a two-word register pair of a `; In` / `; Out` line is `ptr` when the
line's role phrase ends in the word `pointer` ("File pointer", "Pointer"; not "Pointer
size"), or when `PAIR_POINTERS` names it (ReadText's `DX:DI`, used as a pointer though no
comment says so). Only the FP48 pseudo-registers R1/R2 are typed `Real48` (FP48.ASM:23-26:
R1 = DX:BX:AX, R2 = DI:SI:CX, the 6-byte real kernel's operands).

Pascal passing rule: value parameters over 4 bytes, `var` and `const`
are far pointers; a byte-sized value parameter takes a word; the first parameter is at the
highest offset. Routed to `hand` instead: a floating-point value
parameter, a `const` floating-point parameter, a `const` parameter of 4 bytes or less, a string/record/array/floating-point
function result, a method, an untyped parameter, a short string/record value parameter, a type not mapped here (open arrays and
`OpenString` included).

Pascal function results (`result_location`, the convention, not per-routine evidence): 1-byte ordinal AL, 2-byte AX, 4-byte ordinal or
pointer DX:AX, Real DX:BX:AX. This table is TP's documented function-result convention. It was checked per row on the
probes when the data was derived (data/reports/validation-<slug>.csv): a register result
must be written on every path to every return (`result_written`).

A `hand` row ends in one of three states; `source` says which:
- (a) **convention** (`convention_layout`): a Pascal declaration the passing rule did not
  cover, filled from TP's documented calling convention; `source` is the declaration's
  `FILE:line`. Covered: an untyped `var` and a `var` of a type not mapped here are a far
  pointer (`ptr`); a `const` ordinal/pointer of 4 bytes or less is passed by value like a
  value parameter; a `Real` value parameter takes 6 bytes (`Real48`); a string function result
  is a far pointer to the caller's buffer, pushed before the first parameter (so at the
  highest offset) and left on the stack for the caller. Everything else stays unknown,
  open array and `OpenString` parameters included (a hidden High word follows them).
- (b) **source evidence**: a row of proto-hand-<slug>.csv (a derivation input, not shipped) (`HAND_HEADER`,
  `apply_hand`); `source` is one or more `;`-joined `FILE:line[-line]` citations of the ASM
  lines that place every register and slot.
- (c) **unknown**: `kind=unknown`, `params`/`returns`/`flags_out`/`clobbers` empty, and
  `source` is `unknown: <reason>` followed by the original citation in parentheses, if any.

**A slot the callee leaves on the stack is never in `params`** (the validation on the probes
compared the sum of `params` with `RETF n`): a string result pointer is written in `returns` as
`<type>:stack+<K>`, where K is the entry offset just above the popped parameters
(`param_bytes`). Comment prose of the ASM never reaches a mapped row: a register parameter is
named by its register, a stack slot of an ASM helper without `ARG` names by its entry offset
(`stk<n>`). A hand row (b) may instead name a slot by the role its `; In` comment gives it,
spelled as the RTL's own `ARG`s spell that role (`SourceP`, `DestP`, `DestLen`, `StrP`).
"""
import csv
import re
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

from . import rtlnames
from .rtlsrc import AsmModule, AsmProc, SrcInstr, parse_asm
from .tiers import REVIEWERS
from .tpnames import interface_texts, unit_heading

PROTO_HEADER = ["name", "kind", "distance", "params", "returns", "flags_out", "clobbers", "source",
                "source_kind", "reviewer"]
KINDS = ("pascal_far", "pascal_near", "register", "unknown")   # unknown: hand rows only
DISTANCES = ("far", "near", "")
SOURCE_KINDS = ("pas_interface", "pas_interface_carried", "asm_arg", "asm_comment", "hand")
# Units a release ships without interface text, carried from another release's .INT:
# slug -> (the release slug whose install supplies it, units). 7.x ships
# GRAPH3.TPU and TURBO3.TPU but no GRAPH3.INT / TURBO3.INT; the 6.0 (6-11-1991) texts are
# byte-identical to the 10-23-1990 ones. A carried declaration's row is
# `pas_interface_carried` and cites `<slug>/<FILE>:<line>`; validation on the release's
# own probes is its gate.
CARRY = {"70": ("60-1991", ("GRAPH3", "TURBO3")), "701": ("60-1991", ("GRAPH3", "TURBO3"))}
STRUCT_HEADER = ["struct", "field", "offset", "size"]
# FP48.ASM:23-26 names the 6-byte real kernel's pseudo-registers
PSEUDO = {"R1": "DX:BX:AX", "R2": "DI:SI:CX"}
SLUG_LIBRARY = {"40": "4.0", "50": "5.0", "55": "5.5", "60-1990": "6.0 (10-23-1990)", "60-1991": "6.0 (6-11-1991)",
                "70": "7.0 (1992)", "701": "7.01"}
# The stem of every per-release output (<stem>.gdt, <stem>.gdt-spec.json,
# <stem>.prototypes.json), after the FidDb naming convention. The one table: the Java
# scripts mirror it (a test compares them).
RELEASE_STEMS = {"40": "turbo-pascal-4.0-real-mode",
                 "50": "turbo-pascal-5.0-real-mode",
                 "55": "turbo-pascal-5.5-real-mode",
                 "60-1990": "turbo-pascal-6.0-1990-real-mode",
                 "60-1991": "turbo-pascal-6.0-1991-real-mode",
                 "70": "turbo-pascal-7.0-real-mode",
                 "701": "turbo-pascal-7.01-real-mode"}


def release_stem(slug: str) -> str:
    """The file-name stem of a slug's per-release outputs; ValueError names an unknown slug."""
    try:
        return RELEASE_STEMS[slug]
    except KeyError:
        raise ValueError(f"unknown slug {slug!r}; known: {sorted(RELEASE_STEMS)}") from None


# Pascal type -> (fixed-width type, size in bytes, class); class is ord | ptr | real | fp |
# str | rec
TYPE_MAP: dict[str, tuple[str, int, str]] = {
    "byte": ("uint8", 1, "ord"), "shortint": ("int8", 1, "ord"), "char": ("char", 1, "ord"),
    "boolean": ("bool8", 1, "ord"), "bytebool": ("bool8", 1, "ord"),
    "word": ("uint16", 2, "ord"), "integer": ("int16", 2, "ord"),
    "wordbool": ("bool16", 2, "ord"),
    "longint": ("int32", 4, "ord"), "longbool": ("bool32", 4, "ord"),
    "pointer": ("ptr(void)", 4, "ptr"), "pchar": ("ptr(char)", 4, "ptr"),
    "real": ("Real48", 6, "real"), "single": ("float32", 4, "fp"),
    "double": ("float64", 8, "fp"), "extended": ("float80", 10, "fp"),
    "comp": ("comp64", 8, "fp"),
    "string": ("pstr[256]", 256, "str"),
    "text": ("TextRec", 256, "rec"), "file": ("FileRec", 128, "rec"),
}
_ASM_TYPE = {"BYTE": ("uint8", 1), "WORD": ("uint16", 2), "DWORD": ("uint32", 4),
             "QWORD": ("uint64", 8), "TBYTE": ("uint80", 10), "FWORD": ("uint48", 6)}
_BYTE_REGS = {"AL", "AH", "BL", "BH", "CL", "CH", "DL", "DH"}
_WORD_REGS = {"AX", "BX", "CX", "DX", "SI", "DI", "BP", "ES", "DS", "CS", "SS"}
_FLAGS = {"CF", "ZF", "SF", "OF", "PF", "AF", "DF"}


@dataclass
class ProtoRow:
    name: str
    kind: str = "unknown"
    params: str = ""
    returns: str = ""
    flags_out: str = ""
    clobbers: str = ""
    source: str = ""
    source_kind: str = "hand"
    reviewer: str = "pending"
    reason: str = ""     # why a row is `hand` (reported, not written)
    rtl_pas: bool = False  # declaration taken from the RTL .PAS (the version has none)
    distance: str = ""     # far | near | '' (asm: return_distance; interface rows: far)
    basis: str = ""        # hand rows: convention | source | unknown (set by rows_for)


def row_cells(r: ProtoRow) -> list[str]:
    return [r.name, r.kind, r.distance, r.params, r.returns, r.flags_out, r.clobbers, r.source,
            r.source_kind, r.reviewer]


@dataclass
class PasDecl:
    unit: str
    owner: str | None
    name: str
    kind: str                               # procedure | function | constructor | destructor
    params: list[tuple[str, str, str]]      # (name, mode '' | var | const, type ('' untyped))
    result: str | None
    line: int
    directives: tuple[str, ...] = ()


# --- Pascal interface text ---------------------------------------------------------------

_PCOMMENT = re.compile(r"\{.*?\}|\(\*.*?\*\)|'(?:[^'\n]|'')*'", re.S)
_SECTION = re.compile(r"\b(interface|implementation)\b", re.I)
_HEADING = re.compile(
    r"\b(procedure|function|constructor|destructor)\s+([A-Za-z_]\w*)\s*"
    r"(\([^()]*\))?\s*(?::\s*([A-Za-z_]\w*(?:\s*\[[^\]]*\])?))?\s*;", re.I)
_DIRECTIVE = re.compile(r"\s*(far|near|virtual|external|assembler|forward|export|"
                        r"inline\s*\([^)]*\))\s*;", re.I)
_OBJSTART = re.compile(r"\b([A-Za-z_]\w*)\s*=\s*object\b", re.I)
_BLOCKTOK = re.compile(r"\b(of\s+object|record|object|end)\b", re.I)
_ALIAS = re.compile(r"\b([A-Za-z_]\w*)\s*=\s*([^;=]+?)\s*;", re.I)


def _blank(m: re.Match) -> str:
    """A comment or a string literal, kept as its newlines only (line numbers survive)."""
    return "\n" * m[0].count("\n") if not m[0].startswith("'") else "''"


def _interface_part(text: str) -> tuple[str, int]:
    """(comment-free INTERFACE part, its start offset in the comment-free text) — newlines
    are kept, so a line number is the count of newlines before a position plus one."""
    code = _PCOMMENT.sub(_blank, text.replace("\r", ""))
    start = end = None
    for m in _SECTION.finditer(code):
        if m[1].lower() == "interface" and start is None:
            start = m.end()
        elif m[1].lower() == "implementation" and start is not None:
            end = m.start()
            break
    if start is None:
        return "", 0
    return code[:end] if end is not None else code, start


def _object_spans(code: str, start: int) -> list[tuple[int, int, str]]:
    spans = []
    for m in _OBJSTART.finditer(code, start):
        depth = 1
        for t in _BLOCKTOK.finditer(code, m.end()):
            w = t[1].lower()
            if w.startswith("of"):
                continue
            depth += 1 if w in ("record", "object") else -1
            if depth == 0:
                spans.append((m.start(), t.end(), m[1]))
                break
    return spans


def _params(text: str | None) -> list[tuple[str, str, str]]:
    if not text:
        return []
    out = []
    for group in text.strip()[1:-1].split(";"):
        group = " ".join(group.split())
        if not group:
            continue
        mode = ""
        m = re.match(r"(var|const)\s+(.*)$", group, re.I)
        if m:
            mode, group = m[1].lower(), m[2]
        names, _, ty = group.partition(":")
        for n in names.split(","):
            out.append((n.strip(), mode, ty.strip()))
    return out


def parse_interface(text: str, unit: str) -> list[PasDecl]:
    """Procedure/function/constructor/destructor headings of the INTERFACE part, in order;
    a heading inside an `X = object ... end` has owner X."""
    code, start = _interface_part(text)
    if not code:
        return []
    spans = _object_spans(code, start)
    out = []
    for m in _HEADING.finditer(code, start):
        if m[2].lower() == "of":
            continue
        owner = next((s[2] for s in spans if s[0] <= m.start() < s[1]), None)
        dirs = []
        pos = m.end()
        while d := _DIRECTIVE.match(code, pos):
            dirs.append(d[1].split("(")[0].strip().lower())
            pos = d.end()
        res = " ".join(m[4].split()) if m[4] else None
        out.append(PasDecl(unit, owner, m[2], m[1].lower(), _params(m[3]), res,
                           code.count("\n", 0, m.start()) + 1, tuple(dirs)))
    return out


def type_aliases(text: str) -> dict[str, str]:
    """lower-case name -> right-hand side, for the simple `Name = T;` declarations of the
    INTERFACE part that `resolve` can use: `T` an identifier, `string`, `string[n]` or `^T`."""
    code, start = _interface_part(text)
    out: dict[str, str] = {}
    # only `type` sections are scanned (a `const X = Y;` is not a type)
    for a, b in _type_sections(code, start):
        for m in _ALIAS.finditer(code[:b], a):
            rhs = " ".join(m[2].split())
            if re.fullmatch(r"\^?\s*[A-Za-z_]\w*|string\s*\[\s*\d+\s*\]", rhs, re.I):
                out.setdefault(m[1].lower(), rhs)
    return out


_SECTOK = re.compile(r"\b(type|const|var|label|uses|procedure|function|constructor|"
                     r"destructor)\b(\s*[A-Za-z_]\w*)?|[()]", re.I)


def _type_sections(code: str, start: int) -> list[tuple[int, int]]:
    """[(start, end)] of the `type` sections of an interface part: a `type` keyword up to the
    next section keyword (`const`/`var`/`label`/`uses`/`type`) or routine heading at
    parenthesis depth 0 outside an object (a procedural type `= procedure(...)` and a
    method heading do not end it)."""
    spans = _object_spans(code, start)
    out: list[tuple[int, int]] = []
    depth = 0
    cur: int | None = None
    for m in _SECTOK.finditer(code, start):
        if m[0] in "()":
            depth += 1 if m[0] == "(" else -1
            continue
        if depth or any(a <= m.start() < b for a, b, _ in spans):
            continue
        w = m[1].lower()
        if w in ("procedure", "function", "constructor", "destructor"):
            name = (m[2] or "").strip().lower()
            if not name or name == "of":
                continue   # a procedural type inside the section
        if cur is not None:
            out.append((cur, m.start()))
            cur = None
        if w == "type":
            cur = m.end(1)
    if cur is not None:
        out.append((cur, len(code)))
    return out


def resolve(ty: str, aliases: dict[str, str] | None = None,
            depth: int = 0) -> tuple[str, int, str] | None:
    """(fixed-width type, size, class) of a Pascal type, or None when not mapped."""
    if depth > 8 or not ty:
        return None
    t = " ".join(ty.split())
    m = re.fullmatch(r"string\s*\[\s*(\d+)\s*\]", t, re.I)
    if m:
        n = int(m[1]) + 1
        return f"pstr[{n}]", n, "str"
    if t.startswith("^"):
        # a far pointer either way; to an unresolved type it is the generic `ptr`
        inner = resolve(t[1:].strip(), aliases, depth + 1)
        return (f"ptr({inner[0]})" if inner else "ptr"), 4, "ptr"
    if t.lower() in TYPE_MAP:
        return TYPE_MAP[t.lower()]
    if aliases and t.lower() in aliases:
        return resolve(aliases[t.lower()], aliases, depth + 1)
    return None


def result_location(ty: str, aliases: dict[str, str] | None = None) -> tuple[str, str] | None:
    """(fixed-width type, register location) of a Pascal function result, or None (-> hand).

    This is Turbo Pascal's documented function-result register CONVENTION, applied to every
    `pascal_*` row; it is not per-routine evidence. Ordinal types in AL (1 byte) / AX
    (2 bytes); LongInt-sized ordinals and pointers in DX:AX; Real in DX:BX:AX. Anything else
    (string, record, array, 8087 types) is None. The validation on the probes checked that the result register is
    written on every return path. The single place this table lives."""
    r = resolve(ty, aliases)
    if r is None:
        return None
    name, size, cls = r
    if cls == "ord":
        return name, {1: "AL", 2: "AX", 4: "DX:AX"}[size]
    if cls == "ptr":
        return name, "DX:AX"
    if cls == "real":
        return name, "DX:BX:AX"
    return None


def layout_reason(decl: PasDecl, far: bool, aliases: dict[str, str] | None = None
                  ) -> tuple[list[tuple[str, str, int]] | None, str]:
    """(layout, '') or (None, why it is `hand`)."""
    if decl.owner is not None or decl.kind in ("constructor", "destructor"):
        return None, "method"
    if decl.result is not None and result_location(decl.result, aliases) is None:
        return None, "result type"
    slots: list[tuple[str, str, int]] = []
    for name, mode, ty in decl.params:
        if not ty:
            return None, "untyped param"
        r = resolve(ty, aliases)
        if r is None:
            return None, "unmapped type"
        fixed, size, cls = r
        if mode == "var":
            slots.append((name, f"ptr({fixed})", 4))
        elif mode == "const":
            if cls in ("fp", "real"):
                return None, "const floating-point param"
            if size <= 4:
                return None, "small const param"
            slots.append((name, f"ptr({fixed})", 4))
        elif cls in ("fp", "real"):
            return None, "fp value param"
        elif cls in ("str", "rec"):
            if size <= 4:
                return None, "small string/record value param"   # rule does not cover it
            slots.append((name, f"ptr({fixed})", 4))
        elif cls not in ("ord", "ptr"):
            return None, "unmapped type"
        elif size in (1, 2):
            slots.append((name, fixed, 2))
        elif size == 4:
            slots.append((name, fixed, 4))
        else:
            return None, "unmapped type"
    off = 4 if far else 2
    out: list[tuple[str, str, int]] = []
    for name, fixed, slot in reversed(slots):
        out.append((name, fixed, off))
        off += slot
    return list(reversed(out)), ""


def stack_layout(decl: PasDecl, far: bool, aliases: dict[str, str] | None = None
                 ) -> list[tuple[str, str, int]] | None:
    """[(name, type, entry offset)] in Pascal order, or None (-> `hand`)."""
    return layout_reason(decl, far, aliases)[0]


def convention_layout(decl: PasDecl, far: bool, aliases: dict[str, str] | None = None
                      ) -> tuple[str, str, str]:
    """(params, returns, '') or ('', '', why it stays unknown): a hand declaration filled from
    Turbo Pascal's documented calling convention (basis (a)). Over `layout_reason`
    it adds: an untyped `var` and a `var` of an unmapped type are a far pointer (`ptr`); a
    `const` ordinal/pointer of 4 bytes or less is passed by value; a `Real` value parameter
    takes 6 bytes; a string result is a far pointer to the caller's buffer at the highest
    offset, left on the stack (written in `returns` as `ptr(pstr[N]):stack+K`). Not covered
    (unknown): methods, open array/`OpenString` params (hidden High word), any param of a
    type not mapped here (sets, arrays, records other than Text/File), a string/record value
    param of 4 bytes or less, other floating-point types by value, any `const` floating-point
    param (TP's passing of const reals is unverified here),
    `const` of an unmapped or non-ordinal small type, untyped `const`, other result types."""
    if decl.owner is not None or decl.kind in ("constructor", "destructor"):
        return "", "", "method"
    slots: list[tuple[str, str, int]] = []
    for name, mode, ty in decl.params:
        if re.match(r"(openstring\b|array\s+of\b)", ty.strip(), re.I):
            return "", "", "open array or string param"   # a hidden High word follows
        r = resolve(ty, aliases) if ty else None
        if mode == "var":
            slots.append((name, f"ptr({r[0]})" if r else "ptr", 4))
            continue
        if not ty:
            return "", "", "untyped const param"
        if r is None:
            return "", "", f"{mode or 'value'} param of an unmapped type"
        fixed, size, cls = r
        if mode == "const" and cls in ("fp", "real"):
            return "", "", "const floating-point param"   # TP's passing unverified here
        if mode == "const" and size > 4:
            slots.append((name, f"ptr({fixed})", 4))
        elif cls in ("ord", "ptr") and size in (1, 2, 4):
            slots.append((name, fixed, 2 if size <= 2 else 4))   # value, or small const
        elif cls == "real" and mode == "":
            slots.append((name, fixed, 6))
        elif cls in ("str", "rec") and mode == "" and size > 4:
            slots.append((name, f"ptr({fixed})", 4))
        else:
            return "", "", f"{mode or 'value'} {cls} param of {size} bytes"
    off = 4 if far else 2
    items: list[str] = []
    for name, fixed, slot in reversed(slots):
        items.append(f"{name}:{fixed}:stack+{off}")
        off += slot
    returns = ""
    if decl.result is not None:
        loc = result_location(decl.result, aliases)
        r = resolve(decl.result, aliases)
        if loc is not None:
            returns = f"{loc[0]}:{loc[1]}"
        elif r is not None and r[2] == "str":
            returns = f"ptr({r[0]}):stack+{off}"   # the caller's buffer, above the params
        else:
            return "", "", "result type"
    return ";".join(reversed(items)), returns, ""


def pas_row(name: str, decl: PasDecl, file: str, aliases: dict[str, str]) -> ProtoRow:
    far = "near" not in decl.directives
    dist = "far" if far else "near"
    kind = "pascal_far" if far else "pascal_near"
    src = f"{file}:{decl.line}"
    lay, why = layout_reason(decl, far, aliases)
    if lay is None:
        params, returns, why2 = convention_layout(decl, far, aliases)
        if why2:
            return ProtoRow(name, kind, source=src, reason=why2, distance=dist)
        return ProtoRow(name, kind, params, returns, source=src, reason=why, distance=dist,
                        basis="convention")
    ret = ""
    if decl.result is not None:
        ty, loc = result_location(decl.result, aliases)
        ret = f"{ty}:{loc}"
    params = ";".join(f"{n}:{t}:stack+{o}" for n, t, o in lay)
    return ProtoRow(name, kind, params, ret, source=src, source_kind="pas_interface",
                    distance=dist)


# --- ASM ---------------------------------------------------------------------------------

def _reg(spec: str, pseudo: dict[str, str]) -> tuple[str, str] | None:
    """(type, location) of a register operand of a comment line, or None."""
    s = spec.upper()
    if s in pseudo:
        return "Real48", pseudo[s]
    if s in _BYTE_REGS:
        return "uint8", s
    if s in _WORD_REGS:
        return "uint16", s
    parts = s.split(":")
    if len(parts) == 2 and all(p in _WORD_REGS for p in parts):
        return "uint32", s
    return None


def _names_pointer(role: str) -> bool:
    """A comment's role phrase names a pointer: its last word is `pointer` ("File pointer",
    "Pointer"). "Pointer size" names a size, so it does not."""
    words = role.split()
    return bool(words) and words[-1].lower() == "pointer"


def _comment(proc: AsmProc, pseudo: dict[str, str]):
    """(ins, outs, flags, clobbers) from the In/Out/Uses block, or (None, reason)."""
    ins: list[tuple[str, str, str]] = []
    outs: list[tuple[str, str]] = []
    flags: list[str] = []
    for which, lines in (("in", proc.comment_in), ("out", proc.comment_out)):
        for ln in lines:
            m = re.match(r"^(\S+?)\s*=\s*\S", ln)
            if not m:
                return None, "comment unparsed"
            lhs = m[1].upper()
            if which == "out" and lhs in _FLAGS:
                if lhs not in flags:
                    flags.append(lhs)
                continue
            r = _reg(lhs, pseudo)
            if r is None:
                return None, "comment operand"
            if r[0] == "uint32" and _names_pointer(ln.split("=", 1)[1]):
                r = ("ptr", r[1])
            if which == "in":
                if any(i[0] == lhs.replace(":", "_") for i in ins):
                    return None, "comment unparsed"
                ins.append((lhs.replace(":", "_"), r[0], r[1]))
            else:
                outs.append(r)
    clob: list[str] = []
    said_none = False
    for u in proc.uses:
        if u.upper() == "NONE":
            said_none = True
            continue
        if u.upper() not in _BYTE_REGS | _WORD_REGS:
            return None, "comment unparsed"
        clob.append(u.upper())
    if len(outs) > 1:
        return None, "several outputs"
    if said_none and not clob:
        clob = ["none"]   # `; Uses None` stated; an empty cell means no Uses line (unstated)
    return (ins, outs, flags, clob), ""


def register_proto(proc: AsmProc, pseudo: dict[str, str] = PSEUDO,
                   file: str = "") -> ProtoRow | None:
    """A `register` row from the In/Out/Uses block, or None (-> `hand`)."""
    return register_reason(proc, pseudo, file)[0]


def register_reason(proc: AsmProc, pseudo: dict[str, str], file: str
                    ) -> tuple[ProtoRow | None, str]:
    if not (proc.comment_in or proc.comment_out):
        return None, "no prototype source"
    got, why = _comment(proc, pseudo)
    if got is None:
        return None, why
    ins, outs, flags, clob = got
    line = proc.comment_lines[0] if proc.comment_lines else proc.line
    return ProtoRow("", "register", ";".join(f"{n}:{t}:{loc}" for n, t, loc in ins),
                    f"{outs[0][0]}:{outs[0][1]}" if outs else "", ";".join(flags),
                    ";".join(clob), f"{file}:{line}", "asm_comment"), ""


def arg_proto(proc: AsmProc, file: str = "", pseudo: dict[str, str] = PSEUDO) -> ProtoRow:
    """A `pascal_*` row from `ARG`/`ENTRY`/`EXIT`; `hand` (no location) when `EXIT n` does
    not equal the summed `ARG` sizes, or when no `ENTRY` gave the frame."""
    line = proc.arg_decls[0][3] if proc.arg_decls else proc.line
    src = f"{file}:{line}"
    if proc.frame is None:
        return ProtoRow("", source=src, reason="no ENTRY")
    kind = "pascal_far" if proc.frame == "far" else "pascal_near"
    sizes = [_ASM_TYPE[t][1] * c for _, t, c, _ in proc.arg_decls]
    total = sum(sizes)
    if proc.exit_bytes is None:
        return ProtoRow("", kind, source=src, reason="no EXIT")
    if proc.exit_bytes != total:
        return ProtoRow("", kind, source=src, reason="exit mismatch")
    ret = ""
    if proc.comment_in:
        return ProtoRow("", kind, source=src, reason="ARG and In comment")
    if proc.comment_out or proc.uses:
        got, why = _comment(proc, pseudo)
        if got is None:
            return ProtoRow("", kind, source=src, reason=why)
        _, outs, flags, clob = got
        if outs:
            ret = f"{outs[0][0]}:{outs[0][1]}"
    else:
        flags, clob = [], []
    off = 4 if proc.frame == "far" else 2
    items = []
    for (name, ty, count, _), size in zip(reversed(proc.arg_decls), reversed(sizes)):
        base = _ASM_TYPE[ty][0]
        # `ARG X,BYTE,2`: a byte value in a word slot (the slot keeps its 2 bytes)
        one = count == 1 or (ty == "BYTE" and count == 2)
        items.append(f"{name}:{base if one else f'{base}[{count}]'}:stack+{off}")
        off += size
    return ProtoRow("", kind, ";".join(reversed(items)), ret, ";".join(flags),
                    ";".join(clob), src, "asm_arg")


def _span(mod: AsmModule, proc: AsmProc) -> list[SrcInstr]:
    """The routine's own instructions in the canonical stream: from the instruction carrying
    its label to the next instruction carrying another non-local label (empty when the label
    carries no instruction)."""
    names = {lab.name for lab in mod.labels if lab.kind != "local"}
    start = next((i for i, ins in enumerate(mod.instrs) if proc.label in ins.labels), None)
    if start is None:
        return []
    out = []
    for i in range(start, len(mod.instrs)):
        ins = mod.instrs[i]
        if i > start and any(n in names and n != proc.label for n in ins.labels):
            break
        out.append(ins)
    return out


def _label_span(mod: AsmModule, label: str) -> list[SrcInstr]:
    return _span(mod, AsmProc(label, 0))


_BP_SLOT = re.compile(r"(?:SS:)?\[BP\+(\d+)\]")
# an `ARG` (by name or frame slot) read as one half of a pointer: the `.ofs` / `.seg` fields
_HALF = re.compile(r"(?:(?<![\w.\]])([A-Z_]\w*)|(?:SS:)?\[BP\+(\d+)\])\.(?:OFS|SEG)\b")


def pointer_args(mod: AsmModule, proc: AsmProc) -> dict[str, int]:
    """The count-1 `DWORD` `ARG`s used as a segment:offset pair (the far-pointer rule),
    each mapped to the source line of the first such use.
    A use is an LES or LDS whose source operand is the `ARG`'s name (case-insensitive) or
    its frame slot `[BP+k]` (k = entry offset + 2: the frame's BP sits just below the
    return address), or any operand reading the name or slot's `.ofs` or `.seg` half (the
    RTL's pointer fields; a 4-byte number is read as `.w0` / `.w2`), either in the routine's
    own span (`_span`) or in a frameless near
    helper of the same module that the span CALLs (the helper reads the caller's frame,
    e.g. GetPath for DirSet, DIRH.ASM:151-154). A helper that pushes or sets BP has its own
    frame and is not read. Only a routine with an `ENTRY` frame has slots to map."""
    if proc.frame is None:
        return {}
    off = 4 if proc.frame == "far" else 2
    slots: dict[str, str] = {}          # upper name or `BP+k` -> the ARG's name
    for name, ty, count, _ in reversed(proc.arg_decls):
        if ty == "DWORD" and count == 1:
            slots[name.upper()] = name
            slots[f"BP+{off + 2}"] = name
        off += _ASM_TYPE[ty][1] * count
    labels = {lab.name.upper(): lab.name for lab in mod.labels if lab.kind != "local"}
    framed = {p.label.upper() for p in mod.procs if p.frame is not None}
    own = _span(mod, proc)
    spans = [own]
    for ins in own:
        if ins.mnemonic != "CALL":
            continue
        target = ins.operands.split()[-1].upper() if ins.operands.split() else ""
        if target not in labels or target in framed or target == proc.label.upper():
            continue
        helper = _label_span(mod, labels[target])
        if any(i.mnemonic == "PUSH" and i.operands.strip().upper() == "BP" or
               i.mnemonic == "MOV" and i.operands.replace(" ", "").upper().startswith("BP,")
               for i in helper):
            continue
        spans.append(helper)
    out: dict[str, int] = {}
    for span in spans:
        for ins in span:
            ops = ins.operands.upper().replace(" ", "")
            keys = [h[1] or f"BP+{h[2]}" for h in _HALF.finditer(ops)]
            if ins.mnemonic in ("LES", "LDS") and "," in ops:
                src = ops.split(",", 1)[1]
                m = _BP_SLOT.fullmatch(src)
                keys.append(f"BP+{m[1]}" if m else src)
            for key in keys:
                if key in slots and slots[key] not in out:
                    out[slots[key]] = ins.line
    return out


def _retype_pointers(params: str, names: set[str]) -> str:
    items = []
    for n, t, loc in split_items(params):
        items.append(f"{n}:{'ptr' if n in names and t == 'uint32' else t}:{loc}")
    return ";".join(items)


def return_distance(mod: AsmModule, proc: AsmProc) -> str:
    """`far` / `near` / '' from the routine's own returns in the canonical stream: the span
    runs from the instruction carrying the label to the next instruction carrying another
    non-local label. Every return RETF (an `EXIT` of `ENTRY FAR` expands to RETF) -> far;
    every return RET -> near; mixed returns, or none (a fall-through, a JMP out) -> ''."""
    rets = {ins.mnemonic for ins in _span(mod, proc) if ins.mnemonic in ("RET", "RETF")}
    if rets == {"RETF"}:
        return "far"
    if rets == {"RET"}:
        return "near"
    return ""


def asm_row(proc: AsmProc, file: str, pseudo: dict[str, str],
            mod: AsmModule | None = None) -> ProtoRow:
    """`ARG`s -> arg_proto; an `ENTRY` frame with no `ARG` and no `; In` line -> hand (no
    `ARG` does not mean no parameters: RSqrt/RArcTan take their Real in registers); else the
    In/Out/Uses block -> register_proto, or hand."""
    row = _asm_row(proc, file, pseudo)
    row.distance = return_distance(mod, proc) if mod is not None else ""
    if row.source_kind == "asm_arg" and row.distance != row.kind.removeprefix("pascal_"):
        # the frame's EXIT and the span's returns disagree (e.g. TGPC ReadLine: RETF from
        # its EXIT, then near helper subroutines with RET before the next label). Raising
        # stopped the table on real data, so the row goes to hand instead, for review
        return ProtoRow(row.name, source=row.source, reason="distance disagrees with kind",
                        distance=row.distance)
    if row.source_kind == "asm_arg" and mod is not None:
        row.params = _retype_pointers(row.params, pointer_args(mod, proc))
    return row


def _asm_row(proc: AsmProc, file: str, pseudo: dict[str, str]) -> ProtoRow:
    if proc.arg_decls:
        return arg_proto(proc, file, pseudo)
    line = proc.comment_lines[0] if proc.comment_lines else proc.line
    if proc.frame is not None and not proc.comment_in:
        return ProtoRow("", source=f"{file}:{line}", reason="no prototype source")
    row, why = register_reason(proc, pseudo, file)
    if row is not None:
        return row
    return ProtoRow("", source=f"{file}:{line}", reason=why)


# --- structures --------------------------------------------------------------------------

_SE_EQU = re.compile(r"^(f[A-Z]\w*)\s+EQU\s+\(\s*(BYTE|WORD|DWORD)\s+PTR\s+(\d+)\s*\)", re.M)
_SE_SIZE = re.compile(r"^fRecSize\s+EQU\s+(\d+)\s*$", re.M)


def _field_size(ty: str, code: str) -> int:
    t = " ".join(ty.split())
    if t.startswith("^"):
        return 4
    m = re.fullmatch(r"array\s*\[\s*(\d+)\s*\.\.\s*(\d+)\s*\]\s*of\s+(\w+)", t, re.I)
    if m:
        return (int(m[2]) - int(m[1]) + 1) * _field_size(m[3], code)
    r = resolve(t)
    if r is not None:
        return r[1]
    a = re.search(rf"\b{re.escape(t)}\s*=\s*([^;]+);", code, re.I)
    if a:
        return _field_size(a[1], code)
    raise ValueError(f"field type {ty!r} not understood")


def record_layout(dos_text: str, rec: str) -> list[tuple[str, int, int]]:
    """[(field, offset, size)] of a packed record of the DOS interface text."""
    code, start = _interface_part(dos_text)
    m = re.search(rf"\b{rec}\s*=\s*record\b(.*?)\bend\b", code[start:], re.I | re.S)
    if not m:
        raise ValueError(f"record {rec} not found in the DOS interface text")
    out, off = [], 0
    for decl in m[1].split(";"):
        decl = " ".join(decl.split())
        if not decl:
            continue
        names, _, ty = decl.partition(":")
        size = _field_size(ty, code)
        for n in names.split(","):
            out.append((n.strip(), off, size))
            off += size
    return out


def structs(se_asm: str, dos_int: str) -> list[tuple[str, str, int, int]]:
    """(struct, field, offset, size) for FileRec, TextRec (the DOS interface layout, packed)
    and Real48 (6 bytes, opaque: field empty). Raises ValueError when an SE.ASM file-record
    EQU disagrees: every `fX EQU (T PTR n)` must start a TextRec field (of T's size for
    WORD/DWORD), `fX` with X a FileRec field must sit at that field's offset, and `fRecSize`
    must equal TextRec's size. Compared by offset, not name, for TextRec (fOpenProc is
    OpenFunc)."""
    fr = record_layout(dos_int, "FileRec")
    tr = record_layout(dos_int, "TextRec")
    equs = _SE_EQU.findall(se_asm)
    if not equs:
        raise ValueError("no file-record EQUs (fX EQU (T PTR n)) in SE.ASM")
    t_at = {o: s for _, o, s in tr}
    f_at = {n.lower(): o for n, o, _ in fr}
    for name, ty, off in equs:
        off = int(off)
        if off not in t_at:
            raise ValueError(f"{name} at {off} starts no TextRec field")
        if ty in ("WORD", "DWORD") and t_at[off] != _ASM_TYPE[ty][1]:
            raise ValueError(f"{name} is {ty} but the TextRec field at {off} is {t_at[off]} bytes")
        if name[1:].lower() in f_at and f_at[name[1:].lower()] != off:
            raise ValueError(f"{name} at {off} but FileRec.{name[1:]} is at "
                             f"{f_at[name[1:].lower()]}")
    m = _SE_SIZE.search(se_asm)
    tsize = sum(s for _, _, s in tr)
    if not m or int(m[1]) != tsize:
        raise ValueError(f"fRecSize {m[1] if m else 'missing'} != TextRec size {tsize}")
    return ([("FileRec", n, o, s) for n, o, s in fr] + [("TextRec", n, o, s) for n, o, s in tr]
            + [("Real48", "", 0, 6)])


# --- the table ---------------------------------------------------------------------------

@dataclass
class Interface:
    file: str
    decls: list[PasDecl]
    aliases: dict[str, str]
    from_rtl: bool = False
    carried: bool = False   # from another release's install (CARRY)


@dataclass
class Sources:
    interfaces: dict[str, Interface]      # UNIT (upper) -> its interface
    asm: dict[str, AsmModule]             # module stem (upper) -> parsed ASM
    crt_module: str | None                # module of Crt's private routines
    system_modules: list[str]             # real-mode link modules with ASM
    where: dict[str, str]                 # UNIT.NAME (upper) -> FILE:line of an rtlsrc row
    pseudo: dict[str, str] = field(default_factory=lambda: dict(PSEUDO))


RTL_TREES = ("rtl00", "rtl01")


def carry_files(slug: str, int_dir: Path) -> dict[str, tuple[str, Path]]:
    """The `load_sources` carry of a slug: for each `CARRY` unit, the supplying release's
    `.INT` in the install directory beside `int_dir` (`<parent>/<slug>/`). Raises
    ValueError when one is missing."""
    if slug not in CARRY:
        return {}
    src, units = CARRY[slug]
    base = int_dir.parent / src
    out = {}
    for u in units:
        hits = [p for p in base.iterdir() if p.name.upper() == f"{u}.INT"] \
            if base.is_dir() else []
        if len(hits) != 1:
            raise ValueError(f"carry: no {u}.INT in {base}")
        out[u] = (src, hits[0])
    return out


def rtl_tree(slug: str, root: Path) -> Path:
    """The default BP7 RTL source tree of a slug, under local/: the 7.01 tree for 7.01, the
    7.0 tree for every other (5.0, 5.5 and 6.0 have no RTL source of their own)."""
    return root / "local" / "round1" / ("rtl01" if slug == "701" else "rtl00")


def listfid_names(path: Path, slug: str) -> list[str]:
    """FID names (FIDFUNC rows, duplicates kept) of the slug's library in a listfid TSV."""
    lib = f"Turbo Pascal:{SLUG_LIBRARY[slug]}:real-mode"
    out = []
    with open(path, newline="") as f:
        for row in csv.reader(f, delimiter="\t"):
            if row and row[0] == "FIDFUNC" and row[1] == lib:
                out.append(row[2])
    return out


def _asm_lookup(name: str, base: str, modules: Iterable[str], src: Sources) -> ProtoRow:
    w = src.where.get(name.upper())
    if w is not None:
        file, _, line = w.rpartition(":")
        if not file.upper().endswith(".ASM"):
            return ProtoRow(name, source=w, reason="pas implementation")
        mod = src.asm.get(file[:-4].upper())
        proc = next((p for p in mod.procs if p.line == int(line)), None) if mod else None
        if proc is None:
            return ProtoRow(name, source=w, reason="where not a label")
        hits = [(file[:-4].upper(), proc)]
    else:
        hits = [(m, p) for m in modules for p in src.asm[m].procs
                if p.label.upper() == base.upper()]
        if not hits:
            return ProtoRow(name, reason="no label")
        if len(hits) > 1:
            return ProtoRow(name, reason="ambiguous label")
    mod, proc = hits[0]
    row = asm_row(proc, f"{mod}.ASM", src.pseudo, src.asm[mod])
    row.name = name
    return row


_SLOT_BYTES = {"uint8": 1, "int8": 1, "char": 1, "bool8": 1, "uint16": 2, "int16": 2,
               "bool16": 2, "uint32": 4, "int32": 4, "bool32": 4, "float32": 4, "uint48": 6,
               "Real48": 6, "uint64": 8, "float64": 8, "comp64": 8, "uint80": 10,
               "float80": 10}
_LOC_REG = _BYTE_REGS | _WORD_REGS
_CITE = re.compile(r"[\w./-]+\.(?:INT|DOC|PAS|ASM):\d+(?:-\d+)?", re.I)
UNKNOWN = "unknown: "


def split_items(cell: str) -> list[tuple[str, str, str]]:
    """`name:type:location` items of a params cell (a location may hold `:`)."""
    out = []
    for item in cell.split(";") if cell else []:
        parts = item.split(":", 2)
        if len(parts) != 3:
            raise ValueError(f"params item {item!r} is not name:type:location")
        out.append((parts[0], parts[1], parts[2]))
    return out


def _location_ok(loc: str) -> bool:
    return bool(re.fullmatch(r"stack\+\d+", loc)) or (
        bool(loc) and all(p in _LOC_REG for p in loc.split(":")))


def type_ok(ty: str) -> bool:
    """A type the table may carry: a sized fixed-width name (`_SLOT_BYTES`), `T[n]` of one,
    the generic `ptr`, or `ptr(X)` with X such a type, `void`, `pstr[N]`, `TextRec` or
    `FileRec`."""
    if ty in _SLOT_BYTES or ty == "ptr":
        return True
    m = re.fullmatch(r"(\w+)\[(\d+)\]", ty)
    if m:
        return m[1] in _SLOT_BYTES and int(m[2]) > 0
    m = re.fullmatch(r"ptr\((.+)\)", ty)
    if m:
        inner = m[1]
        return (inner in ("void", "TextRec", "FileRec") or type_ok(inner)
                or bool(re.fullmatch(r"pstr\[\d+\]", inner)))
    return False


def _slot(ty: str) -> int:
    """Stack bytes of a parameter: a far pointer 4, `T[n]` n times T, at least a word, even."""
    if not type_ok(ty):
        raise ValueError(f"type {ty!r} is not a known type")
    if ty.startswith("ptr"):
        return 4
    m = re.fullmatch(r"(\w+)\[(\d+)\]", ty)
    n = _SLOT_BYTES[m[1]] * int(m[2]) if m else _SLOT_BYTES[ty]
    return max(2, n + (n & 1))


def param_bytes(kind: str, params: str, returns: str = "") -> int:
    """The bytes a `pascal_*` routine pops (what its `RETF n`/`RET n` must say): the summed
    stack slots of `params`. Raises ValueError unless the slots are contiguous from the
    return address up (4 far, 2 near), every location is on the stack, and a `returns` on
    the stack sits just above them (the caller-retained result pointer)."""
    base = {"pascal_far": 4, "pascal_near": 2}[kind]
    off = base
    for name, ty, loc in sorted(split_items(params),
                                key=lambda i: int(i[2].removeprefix("stack+"))
                                if i[2].startswith("stack+") else -1):
        if not loc.startswith("stack+"):
            raise ValueError(f"{name}: {kind} parameter not on the stack: {loc!r}")
        if int(loc[6:]) != off:
            raise ValueError(f"{name}: at {loc}, expected stack+{off}")
        off += _slot(ty)
    if "stack+" in returns and not returns.endswith(f":stack+{off}"):
        raise ValueError(f"returns {returns!r}: a stack result must sit at stack+{off}")
    return off - base


HAND_HEADER = ["name", "params", "returns", "flags_out", "clobbers", "source"]
# the optional last column: `far` | `near` | empty, for a row whose own
# span gives no distance (a fall-through entry into a shared body); a file without it reads
# as before, and a row may stop before it (read as empty)
HAND_HEADER_DIST = HAND_HEADER + ["distance"]


def read_hand(path: Path) -> dict[str, dict[str, str]]:
    """name -> row of a proto-hand-<slug>.csv, a derivation input not
    shipped (basis (b) fills and (c) reasons)."""
    with open(path, newline="") as f:
        r = csv.reader(f)
        head = next(r, None)
        if head not in (HAND_HEADER, HAND_HEADER_DIST):
            raise ValueError(f"{path}: header is not {','.join(HAND_HEADER)}[,distance]")
        out: dict[str, dict[str, str]] = {}
        for n, cells in enumerate(r, 2):
            if not cells:
                continue        # a blank line, skipped as csv.DictReader does
            # a row may leave out the trailing `distance` (so the rows that predate the
            # column stay as they were); any other cell count is refused
            if len(cells) not in (len(HAND_HEADER), len(head)):
                raise ValueError(f"{path}:{n}: the row does not have the header's columns")
            row = dict(zip(head, cells))
            if row["name"] in out:
                raise ValueError(f"{path}:{n}: {row['name']} given twice")
            row.setdefault("distance", "")
            if row["distance"] not in ("far", "near", ""):
                raise ValueError(f"{path}:{n}: distance {row['distance']!r} not allowed")
            out[row["name"]] = row
    return out


def apply_hand(rows: list[ProtoRow], hand: dict[str, dict[str, str]]) -> None:
    """Fill hand rows from source evidence (basis (b)), or give an examined row its unknown
    reason (a `source` of `unknown: <reason>`, other cells empty). Raises ValueError on a name
    that is not an unfilled `hand` row, a cell without a location, a citation that is not
    `FILE:line[-line]`, register and stack parameters mixed, or stack slots that do not add
    up (`param_bytes`). Kind: a stack slot -> `pascal_<distance>` (the row's own kind or
    return distance, which must agree), else `register`. A hand `distance` sets the
    distance of a row whose own is empty (a fall-through entry) and must equal it
    otherwise; a register row with no parameter, result or flag needs a distance."""
    by = {r.name: r for r in rows}
    for name, h in hand.items():
        row = by.get(name)
        if row is None or row.source_kind != "hand" or row.basis:
            raise ValueError(f"{name}: not an unfilled hand row of this table")
        hd = h.get("distance", "")
        if hd and row.distance and hd != row.distance:
            raise ValueError(f"{name}: hand distance {hd!r} contradicts the span's "
                             f"{row.distance!r}")
        if hd and row.kind.startswith("pascal_") and hd != row.kind.removeprefix("pascal_"):
            raise ValueError(f"{name}: hand distance {hd!r} contradicts the {row.kind} "
                             f"its ENTRY implies")
        if h["source"].startswith(UNKNOWN):
            if hd or any(h[c] for c in ("params", "returns", "flags_out", "clobbers")):
                raise ValueError(f"{name}: an unknown row has cells")
            row.reason, row.basis = h["source"][len(UNKNOWN):].strip(), "unknown"
            continue
        if not all(_CITE.fullmatch(c) for c in h["source"].split(";")):
            raise ValueError(f"{name}: source {h['source']!r} is not FILE:line citations")
        items = split_items(h["params"])
        rty, _, rloc = h["returns"].partition(":")
        if any(not _location_ok(loc) for _, _, loc in items) or (
                h["returns"] and not (rty and _location_ok(rloc))):
            raise ValueError(f"{name}: a parameter or the result has no valid location")
        on_stack = [loc.startswith("stack+") for _, _, loc in items] + (
            [rloc.startswith("stack+")] if h["returns"] else [])
        if any(on_stack):
            if not all(s for s, (_, _, loc) in zip(on_stack, items)):
                raise ValueError(f"{name}: register and stack parameters mixed")
            dist = row.kind.removeprefix("pascal_") if row.kind.startswith("pascal_") \
                else (row.distance or hd)
            if dist not in ("far", "near") or (row.distance and row.distance != dist):
                raise ValueError(f"{name}: kind {row.kind!r} and distance {row.distance!r} "
                                 f"give no pascal kind")
            kind = f"pascal_{dist}"
            try:
                param_bytes(kind, h["params"], h["returns"])
            except ValueError as e:
                raise ValueError(f"{name}: {e}") from None
        else:
            kind = "register"
        if hd:
            row.distance = hd
        row.kind, row.params, row.returns = kind, h["params"], h["returns"]
        row.flags_out, row.clobbers, row.source = h["flags_out"], h["clobbers"], h["source"]
        row.basis = "source"
        try:
            check_cells(row_cells(row), {c: i for i, c in enumerate(PROTO_HEADER)})
        except ValueError as e:
            raise ValueError(f"{name}: {e}") from None


REVIEW_HEADER = ["name", "verdict", "reason"]
VERDICTS = ("confirm", "unknown-ok", "reject")
# a row whose cells changed since its last verdict and that awaits a new independent review:
# read_review accepts it, apply_review refuses the whole table while any row is pending
PENDING = "pending"
REVIEWED = "controller+review"


def read_review(path: Path) -> dict[str, tuple[str, str]]:
    """name -> (verdict, reason) of a proto-review-<slug>.csv, a derivation input not shipped (the
    verdicts of the independent review, or `pending` for a row awaiting one). Raises on
    a bad header, a row without exactly three fields (a reason holding a comma must be
    quoted; read loosely, the reason would end at its first comma), an unknown verdict, a
    name given twice, or a `reject` without a reason."""
    with open(path, newline="") as f:
        r = csv.DictReader(f)
        if r.fieldnames != REVIEW_HEADER:
            raise ValueError(f"{path}: header is not {','.join(REVIEW_HEADER)}")
        out: dict[str, tuple[str, str]] = {}
        for n, row in enumerate(r, 2):
            if None in row or None in row.values():
                raise ValueError(f"{path}:{n}: not {len(REVIEW_HEADER)} fields (quote a "
                                 f"reason that holds a comma)")
            if row["name"] in out:
                raise ValueError(f"{path}:{n}: {row['name']} given twice")
            if row["verdict"] not in VERDICTS + (PENDING,):
                raise ValueError(f"{path}:{n}: verdict {row['verdict']!r} not allowed")
            if row["verdict"] == "reject" and not row["reason"].strip():
                raise ValueError(f"{path}:{n}: a reject needs a reason")
            out[row["name"]] = (row["verdict"], row["reason"].strip())
    return out


def apply_review(rows: list[ProtoRow], review: dict[str, tuple[str, str]]) -> dict[str, int]:
    """Apply the verdicts; every row ends `controller+review`. `confirm` keeps the row;
    `unknown-ok` requires an unknown hand row; `reject` makes the row an unknown hand row
    (cells empty, `source` = `unknown: <reason>`, distance kept). Raises ValueError unless the
    review names every row exactly once (no missing, no extra names), and while any verdict
    is `pending`. Returns the counts."""
    names = {r.name for r in rows}
    missing, extra = sorted(names - review.keys()), sorted(review.keys() - names)
    if missing or extra:
        raise ValueError(f"missing {missing[:5]} ({len(missing)}), "
                         f"not in the table {extra[:5]} ({len(extra)})")
    pending = sorted(n for n, (v, _) in review.items() if v == PENDING)
    if pending:
        raise ValueError(f"pending {pending[:5]} ({len(pending)}): these rows await a "
                         f"review verdict")
    counts = dict.fromkeys(VERDICTS, 0)
    for r in rows:
        verdict, reason = review[r.name]
        if verdict == "unknown-ok" and not (r.source_kind == "hand" and r.kind == "unknown"):
            raise ValueError(f"{r.name}: unknown-ok on a row that is not an unknown hand row")
        if verdict == "confirm" and r.source_kind == "hand" and r.kind == "unknown":
            raise ValueError(f"{r.name}: confirm on an unknown hand row (use unknown-ok)")
        if verdict == "reject":
            r.kind, r.params, r.returns, r.flags_out, r.clobbers = "unknown", "", "", "", ""
            r.source, r.source_kind = f"{UNKNOWN}{reason}", "hand"
            r.reason, r.basis = reason, "unknown"
        r.reviewer = REVIEWED
        counts[verdict] += 1
    return counts


def finalize_unknown(rows: list[ProtoRow]) -> None:
    """Every hand row not filled by (a) or (b) becomes (c): kind unknown, cells empty, source
    `unknown: <reason>` plus its original citation in parentheses."""
    for r in rows:
        if r.source_kind != "hand" or r.basis in ("convention", "source"):
            continue
        cite = f" ({r.source})" if r.source else ""
        r.kind, r.params, r.returns, r.flags_out, r.clobbers = "unknown", "", "", "", ""
        r.source, r.basis = f"{UNKNOWN}{r.reason or 'no reason recorded'}{cite}", "unknown"


def rows_for(slug: str, names: list[str], src: Sources,
             hand: dict[str, dict[str, str]] | None = None) -> list[ProtoRow]:
    """One row per distinct FID name, sorted by name; `hand` rows filled by convention
    (a), by `hand` (b, `apply_hand`), else unknown (c)."""
    out = _rows(slug, names, src)
    apply_hand(out, hand or {})
    finalize_unknown(out)
    return out


# Register pairs no comment calls a pointer but the code uses as one (from review):
# name -> (parameter, evidence). ReadText hands DX:DI to its callback as an ES:DI
# segment:offset pair (TGPC.ASM:59-71) and its callers fill DX:DI from a pointer's
# `.ofs`/`.seg` halves (TPCH.ASM:39-40). Applied to the `asm_comment` row only; a row that
# does not hold the parameter as `uint32` raises (the override went stale).
PAIR_POINTERS = {"System.ReadText": ("DX_DI", "TGPC.ASM:59-71;TPCH.ASM:39-40")}


# Results an `asm_arg` row cannot read from the source's ARG/ENTRY/EXIT lines (from
# review): name -> (returns cell, citation appended to `source`). CrtRead zeroes AX
# before its EXIT, which leaves AX alone (CRT.ASM:649-653), and DoFunction keeps a non-zero
# AX of a text-file procedure as InOutRes (TCTL.ASM:225-228): the contract of CrtOpen and
# CrtWrite. Applied to the `asm_arg` row only; a row that is not `asm_arg` or already has a
# result raises (the override went stale).
ASM_RESULTS = {"Crt.CrtRead": ("uint16:AX", "CRT.ASM:649-653")}


def _asm_result(row: ProtoRow) -> ProtoRow:
    returns, cite = ASM_RESULTS[row.name]
    if row.source_kind != "asm_arg" or row.returns:
        raise ValueError(f"{row.name}: ASM_RESULTS gives it {returns}, but the row is "
                         f"{row.source_kind} with returns {row.returns!r}")
    row.returns = returns
    row.source = f"{row.source};{cite}"
    return row


def _pair_pointer(row: ProtoRow) -> ProtoRow:
    param, _ = PAIR_POINTERS[row.name]
    items = split_items(row.params)
    if not any(n == param and t == "uint32" for n, t, _ in items):
        raise ValueError(f"{row.name}: PAIR_POINTERS names {param}, which the row "
                         f"({row.params!r}) does not hold as uint32")
    row.params = ";".join(f"{n}:{'ptr' if n == param else t}:{loc}" for n, t, loc in items)
    return row


def _rows(slug: str, names: list[str], src: Sources) -> list[ProtoRow]:
    del slug  # the sources are already the slug's
    out = []
    for name in sorted(set(names)):
        unit, _, base = name.partition(".")
        u = unit.upper()
        if u == "SYSTEM":
            row = _asm_lookup(name, base, src.system_modules, src)
            if name in PAIR_POINTERS and row.source_kind == "asm_comment":
                row = _pair_pointer(row)
            out.append(row)
            continue
        iface = src.interfaces.get(u)
        decl = None
        if iface is not None:
            decl = next((d for d in iface.decls
                         if d.owner is None and d.name.upper() == base.upper()), None)
        if decl is not None:
            row = pas_row(name, decl, iface.file, iface.aliases)
            row.rtl_pas = iface.from_rtl
            if iface.carried and row.source_kind == "pas_interface":
                row.source_kind = "pas_interface_carried"
            out.append(row)
        elif u == "CRT" and src.crt_module:
            row = _asm_lookup(name, base, [src.crt_module], src)
            if name in ASM_RESULTS:
                row = _asm_result(row)
            out.append(row)
        else:
            out.append(ProtoRow(name, reason="not in interface" if iface else
                                "no interface text"))
    return out


def load_sources(slug: str, int_dir: Path, rtl: Path, inputs: Path,
                 carry: dict[str, tuple[str, Path]] | None = None) -> Sources:
    """`carry`: UNIT (upper) -> (citation prefix, interface file) for a unit the release
    ships no interface text for (`CARRY`, `carry_files`); used only when neither the
    install nor the RTL tree gives that unit an interface."""
    interfaces: dict[str, Interface] = {}
    files = {p.name.upper(): p.name for p in int_dir.iterdir()} if int_dir.is_dir() else {}
    for stem, text in (interface_texts(int_dir) if int_dir.is_dir() else {}).items():
        if stem.upper() == "SYSTEM":
            continue   # System's prototypes come from the ASM only
        fname = files.get(f"{stem.upper()}.INT") or files.get(f"{stem.upper()}.DOC")
        interfaces[stem.upper()] = Interface(fname, parse_interface(text, stem),
                                             type_aliases(text))
    # the version's own unit source (`unit X;` in X.PAS of the install) next, then the RTL
    # tree's .PAS, cited with its tree's folder name (e.g. rtl00/MSGBOX.PAS) so a row taken
    # from the 7.0 RTL for another version says so
    trees = [(int_dir, "", False), (rtl, f"{rtl.name}/", True)]
    for tree, prefix, from_rtl in trees:
        if not tree.is_dir():
            continue
        for p in sorted(tree.iterdir()):
            u = p.stem.upper()
            if p.suffix.upper() != ".PAS" or u in interfaces or u == "SYSTEM":
                continue
            text = p.read_bytes().decode("latin-1")
            head = unit_heading(text)
            if head is None or head.upper() != u:
                continue
            interfaces[u] = Interface(prefix + p.name, parse_interface(text, p.stem),
                                      type_aliases(text), from_rtl)
    for u, (prefix, path) in (carry or {}).items():
        if u in interfaces:
            continue
        text = path.read_bytes().decode("latin-1")
        interfaces[u] = Interface(f"{prefix}/{path.name}", parse_interface(text, path.stem),
                                  type_aliases(text), carried=True)
    asm: dict[str, AsmModule] = {}
    linked: list[str] = []
    sysp = rtl / "SYSTEM.PAS"
    if sysp.exists():
        linked = rtlnames.link_modules(sysp.read_bytes().decode("latin-1"), {"MSDOS"})
    for mod in linked + ["CRT"]:
        p = rtl / f"{mod}.ASM"
        if p.exists() and mod not in asm:
            asm[mod] = parse_asm(p.read_bytes().decode("latin-1"), mod)
    where: dict[str, str] = {}
    rn = inputs / f"rtl-names-{slug}.csv"
    if rn.exists():
        with open(rn, newline="") as f:
            for r in csv.DictReader(f):
                where[f"{r['unit']}.{r['name']}".upper()] = r["where"]
    return Sources(interfaces, asm, "CRT" if "CRT" in asm else None,
                   [m for m in linked if m in asm and m != "CRT"], where)


def read_table(path: Path) -> list[list[str]]:
    with open(path, newline="") as f:
        r = csv.reader(f)
        if next(r, None) != PROTO_HEADER:
            raise ValueError(f"{path}: header is not {','.join(PROTO_HEADER)}")
        rows = list(r)
    col = {h: i for i, h in enumerate(PROTO_HEADER)}
    for n, row in enumerate(rows, 2):
        if len(row) != len(PROTO_HEADER) or row[col["reviewer"]] not in REVIEWERS:
            raise ValueError(f"{path}:{n}: bad row")
        kind, sk, dist = row[col["kind"]], row[col["source_kind"]], row[col["distance"]]
        if kind not in KINDS or sk not in SOURCE_KINDS or dist not in DISTANCES:
            raise ValueError(f"{path}:{n}: kind {kind!r} / distance {dist!r} / source_kind "
                             f"{sk!r} not allowed")
        if kind == "unknown" and sk != "hand":
            raise ValueError(f"{path}:{n}: kind unknown on a {sk} row")
        try:
            check_cells(row, col)
        except (ValueError, KeyError) as e:
            raise ValueError(f"{path}:{n}: {row[0]}: {e}") from None
    return rows


def check_cells(row: list[str], col: dict[str, int]) -> None:
    """A row's cells agree with its state: an `unknown: ` source iff kind unknown, and then no
    cells; otherwise a `FILE:line` citation (`;`-joined for a hand row or an ASM_RESULTS
    row), a location on every
    parameter and the result, a `ptr` type on a stack result, and stack slots that add up
    (`param_bytes`)."""
    kind, src = row[col["kind"]], row[col["source"]]
    params, returns = row[col["params"]], row[col["returns"]]
    if kind == "unknown" or src.startswith(UNKNOWN):
        if kind != "unknown" or not src.startswith(UNKNOWN) or any(
                row[col[c]] for c in ("params", "returns", "flags_out", "clobbers")):
            raise ValueError("an unknown row must have kind unknown, an `unknown: ` source "
                             "and no cells")
        return
    joined = row[col["source_kind"]] == "hand" or row[col["name"]] in ASM_RESULTS
    cites = src.split(";") if joined else [src]
    if not all(_CITE.fullmatch(c) for c in cites):
        raise ValueError(f"source {src!r} is not FILE:line")
    items = split_items(params)
    rty, _, rloc = returns.partition(":")
    if any(not _location_ok(loc) for _, _, loc in items) or (
            returns and not (rty and _location_ok(rloc))):
        raise ValueError("a parameter or the result has no valid location")
    for name, ty, _ in items:
        if not name:
            raise ValueError("a parameter has no name")
        if not type_ok(ty):
            raise ValueError(f"parameter {name}: type {ty!r} is not a known type")
    if returns and not type_ok(rty):
        raise ValueError(f"result type {rty!r} is not a known type")
    if rloc.startswith("stack+") and not rty.startswith("ptr"):
        raise ValueError(f"a stack result must be a pointer (the caller's buffer), not {rty!r}")
    flags = [f for f in row[col["flags_out"]].split(";") if f]
    if any(f not in _FLAGS for f in flags):
        raise ValueError(f"flags_out {row[col['flags_out']]!r} holds an unknown flag")
    clob = [c for c in row[col["clobbers"]].split(";") if c]
    if any(c not in _LOC_REG and c != "none" for c in clob) or ("none" in clob and len(clob) > 1):
        raise ValueError(f"clobbers {row[col['clobbers']]!r} holds a non-register")
    if kind == "register":
        if any(loc.startswith("stack+") for _, _, loc in items) or rloc.startswith("stack+"):
            raise ValueError("a register row has a stack location")
        if not (items or returns or flags) and not (
                row[col["source_kind"]] == "hand" and row[col["distance"]] in ("far", "near")):
            # a hand row may state a routine that takes and returns nothing (its distance
            # given); any other empty register row says nothing
            raise ValueError("a register row has no param, result or flag")
    if kind.startswith("pascal_"):
        param_bytes(kind, params, returns)   # params on the stack; the result either


def write_table(rows: list[ProtoRow], path: Path) -> None:
    with open(path, "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(PROTO_HEADER)
        for r in rows:
            w.writerow(row_cells(r))


def write_structs(rows: list[tuple[str, str, int, int]], path: Path) -> None:
    with open(path, "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(STRUCT_HEADER)
        for r in rows:
            w.writerow(r)


# --- the .gdt spec -----------------------------------------------------------------------

# The FidDb files a slug's .gdt pairs with: the combined file plus the slug's family file
COMBINED_FIDB = "turbo-pascal-real-mode.fidb"
SLUG_FIDB_FAMILY = {"40": "turbo-pascal-4-real-mode.fidb",
                    "50": "turbo-pascal-5-real-mode.fidb",
                    "55": "turbo-pascal-5-real-mode.fidb",
                    "60-1990": "turbo-pascal-6.0-real-mode.fidb",
                    "60-1991": "turbo-pascal-6.0-real-mode.fidb",
                    "70": "turbo-pascal-7-real-mode.fidb",
                    "701": "turbo-pascal-7-real-mode.fidb"}
CONVENTION = {"far": "__stdcall16far", "near": "__stdcall16near"}
VALIDATION_HEADER = ["slug", "name", "status", "row_sha"]
VALIDATION_STATUS = ("pass", "fail")
C_ORDER_NOTE = "Parameters in C order (reversed from Pascal order)."
RESULT_NOTE = "Result pointer is pushed by the caller and not popped by the callee."
RESULT_PARAM = "__result"
# result locations __stdcall16far/__stdcall16near can express (x86-16.cspec outputs: AX for
# 1-2 bytes, DX:AX for 3-4); a larger result (Real48 in DX:BX:AX) would become a hidden
# return-pointer parameter and shift every stack parameter, so such a row stays out
EXPRESSIBLE_RETURNS = ("AL", "AX", "DX:AX")


def row_sha(params: str, returns: str, distance: str, kind: str) -> str:
    """The validation CSV's `row_sha`: sha256 (hex, lower-case) of the UTF-8 bytes of
    `params|returns|distance|kind`, the four cells exactly as in the table row (the
    arguments in that same order). `read_validation` refuses a digest that is not 64
    lower-case hex digits."""
    import hashlib
    return hashlib.sha256(f"{params}|{returns}|{distance}|{kind}".encode()).hexdigest()


def read_validation(path: Path, slug: str) -> dict[str, tuple[str, str]]:
    """name -> (status, row_sha) of the `slug` rows of the validation CSV (header
    starting `slug,name,status,row_sha`, further columns ignored; status `pass` | `fail`;
    rows of other slugs ignored). An empty file, or a header alone, gives {} (nothing
    passes). Raises ValueError on an ABSENT file (a mistyped path must not silently build
    empty artifacts), a bad header or status, or a (slug, name) twice."""
    if not path.exists():
        raise ValueError(f"no validation file {path}")
    with open(path, newline="") as f:
        r = csv.reader(f)
        head = next(r, None)
        if head is None:
            return {}
        if head[:4] != VALIDATION_HEADER:
            raise ValueError(f"{path}: header does not start {','.join(VALIDATION_HEADER)}")
        seen: set[tuple[str, str]] = set()
        out: dict[str, tuple[str, str]] = {}
        for n, row in enumerate(r, 2):
            if len(row) < 4:
                raise ValueError(f"{path}:{n}: short row")
            s, name, status, sha = row[:4]
            if not re.fullmatch(r"[0-9a-f]{64}", sha):
                raise ValueError(f"{path}:{n}: row_sha {sha!r} is not 64 lower-case hex digits")
            if status not in VALIDATION_STATUS:
                raise ValueError(f"{path}:{n}: status {status!r} not allowed")
            if (s, name) in seen:
                raise ValueError(f"{path}:{n}: {s} {name} given twice")
            seen.add((s, name))
            if s == slug:
                out[name] = (status, sha)
    return out


def read_structs(path: Path) -> list[tuple[str, str, int, int]]:
    """(struct, field, offset, size) rows of a `data/reports/structs-<slug>.csv`."""
    with open(path, newline="") as f:
        r = csv.reader(f)
        if next(r, None) != STRUCT_HEADER:
            raise ValueError(f"{path}: header is not {','.join(STRUCT_HEADER)}")
        return [(s, fld, int(o), int(z)) for s, fld, o, z in r]


def _structures(rows: list[tuple[str, str, int, int]]) -> list[dict]:
    """One {name, size, fields} per struct, in first-seen order. A struct of one row with an
    empty field is opaque (Real48): its size, no fields. Fields must be contiguous from 0."""
    by: dict[str, list[tuple[str, int, int]]] = {}
    for s, fld, off, size in rows:
        by.setdefault(s, []).append((fld, off, size))
    out = []
    for s, fields in by.items():
        if len(fields) == 1 and not fields[0][0]:
            if fields[0][1] != 0 or fields[0][2] <= 0:
                raise ValueError(f"opaque struct {s}: offset 0 and a size expected")
            out.append({"name": s, "size": fields[0][2], "fields": []})
            continue
        off = 0
        for fld, o, size in fields:
            if not fld or o != off or size <= 0:
                raise ValueError(f"struct {s}: field {fld!r} at {o}, expected {off}")
            off += size
        out.append({"name": s, "size": off,
                    "fields": [{"name": f, "offset": o, "size": z} for f, o, z in fields]})
    return out


def _pstrings(ty: str) -> set[int]:
    return {int(n) for n in re.findall(r"pstr\[(\d+)\]", ty)}


def type_bytes(ty: str) -> int:
    """Bytes of a table type as a value (a far pointer 4, `T[n]` n times T)."""
    if not type_ok(ty):
        raise ValueError(f"type {ty!r} is not a known type")
    if ty.startswith("ptr"):
        return 4
    m = re.fullmatch(r"(\w+)\[(\d+)\]", ty)
    return _SLOT_BYTES[m[1]] * int(m[2]) if m else _SLOT_BYTES[ty]


def _ghidra_align(ty: str) -> int | None:
    """Stack alignment of a parameter type under the stock x86-16 cspec (see
    `ghidra_stack_offsets`), or None when not modelled: a scalar or pointer of at most 4
    bytes aligns to its size rounded up to a power of two (never below the pentry's 2); an
    array aligns like its element and the opaque Real48 struct to 2. Scalars over 4 bytes
    (`float64`, `float80`, `comp64`, `uint64`, `uint48`) are not modelled: their alignment
    comes from Ghidra's data organization, which was not measured, so such a row is routed
    to `storage_not_expressible` (no real pascal row has one)."""
    m = re.fullmatch(r"(\w+)\[(\d+)\]", ty)
    if m:
        return _ghidra_align(m[1])
    if ty == "Real48":
        return 2
    n = type_bytes(ty)
    if n > 4:
        return None
    return 4 if n > 2 else 2


def ghidra_stack_offsets(params: list[dict], distance: str) -> list[int] | None:
    """The entry offsets Ghidra's stock `__stdcall16far` / `__stdcall16near` give the
    parameters (C order, each a {type, size}), or None when a type is not modelled.
    Measured with PrototypeModel.getStorageLocations in BuildTpGdt.java (2026-12-10, Ghidra
    12.3-DEV): x86-16.cspec:90 declares the stack pentry with align=2, but a type alignment
    above that wins, and that cspec's size_alignment_map is commented out, so a 4-byte
    scalar or far pointer is 4-aligned (107 real rows across the five tables moved). The
    alignment is RELATIVE TO THE PENTRY BASE, not the absolute offset (ParamEntry.java
    getAddrBySlot, `(slotnum*alignment) % typeAlign`, slots counted from the base +4 far /
    +2 near): a near routine's first `ptr` stays at +2, and a far one's `ptr` after a word at
    +4 goes to +8. An array of bytes and the opaque Real48 struct stay 2-aligned. Each next
    slot starts after the previous one rounded up to 2. BuildTpGdt.java's storage assertion
    stays as the backstop: if this model and Ghidra disagree, the build fails."""
    base = 4 if distance == "far" else 2
    out, rel = [], 0
    for p in params:
        a = _ghidra_align(p["type"])
        if a is None:
            return None
        rel = (rel + a - 1) // a * a
        out.append(base + rel)
        rel += p["size"] + (p["size"] & 1)
    return out


def fidb_pairs(slug: str, fidbs: list[Path], allowed_dir: Path) -> list[dict]:
    """{file, sha256} of the FidDbs a slug's artifacts pair with, combined file first.
    `fidbs` must be exactly the combined file and the slug's family file (by basename), both
    directly in `allowed_dir`, judged on the resolved paths (a symlink named like a paired
    file counts as the file it points at) and checked before either is read."""
    import hashlib
    fidbs = [p.resolve() for p in fidbs]
    if len(set(fidbs)) != len(fidbs):
        raise ValueError(f"the paired FidDbs resolve to the same file: {[str(p) for p in fidbs]}")
    want = {COMBINED_FIDB, SLUG_FIDB_FAMILY[slug]}
    got = [p.name for p in fidbs]
    if sorted(got) != sorted(want) or len(set(got)) != len(got):
        raise ValueError(f"slug {slug} pairs with {sorted(want)}, given {got}")
    where = {p.parent for p in fidbs}
    if where != {allowed_dir.resolve()}:
        raise ValueError(f"the paired FidDbs must both sit in {allowed_dir}, given "
                         f"{sorted(str(w) for w in where)}")
    return [{"file": p.name, "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
            for p in sorted(fidbs, key=lambda p: (p.name != COMBINED_FIDB, p.name))]


def check_validation(slug: str, rows: list[list[str]],
                     validation: dict[str, tuple[str, str]]) -> None:
    """Every validated name must be a row of `rows`, with a matching `row_sha`."""
    col = {h: i for i, h in enumerate(PROTO_HEADER)}
    by_name = {row[col["name"]]: row for row in rows}
    for name, (_, sha) in validation.items():
        row = by_name.get(name)
        if row is None:
            raise ValueError(f"validation names {name}, which is not in the {slug} table")
        if sha != row_sha(row[col["params"]], row[col["returns"]], row[col["distance"]],
                          row[col["kind"]]):
            raise ValueError(f"validation row_sha of {name} is stale (the table row changed)")


def gdt_spec(slug: str, rows: list[list[str]], struct_rows: list[tuple[str, str, int, int]],
             validation: dict[str, tuple[str, str]], fidbs: list[Path],
             allowed_dir: Path, keep_shared_base_names: bool = False) -> dict:
    """The input of BuildTpGdt.java for one slug: the reviewed `pascal_*` rows whose name
    passed validation, parameters in C order (the lowest stack offset first; a stack result
    pointer last, as `__result`, with a void return), the structures, the named string types
    and the paired FidDbs' sha256. `fidbs` must be exactly the combined file and the slug's family file (by
    basename), both directly in `allowed_dir` (checked before either is read).
    `validation` is `read_validation`'s result: every name must be a row of `rows` and its
    `row_sha` must match the row. Raises ValueError on any of these, a name that is not
    `Unit.Name`, or offsets that do not strictly increase in C order.
    `keep_shared_base_names` (measurement only) disables the `base_name_not_unique` skip."""
    pairs = fidb_pairs(slug, fidbs, allowed_dir)
    col = {h: i for i, h in enumerate(PROTO_HEADER)}
    check_validation(slug, rows, validation)
    skipped = dict.fromkeys(("unvalidated", "unreviewed", "not_pascal", "no_distance",
                             "return_not_expressible", "storage_not_expressible",
                             "base_name_not_unique"), 0)
    # Ghidra's Apply Function Data Types matches a definition by the part of a function's
    # name after its last `.` only, so a base name two FID names of the library share would
    # land on the other unit's function. The table holds one row per distinct FID name of
    # the slug's library (`listfid_names`), so its names are that set.
    bases = Counter(row[col["name"]].rsplit(".", 1)[-1] for row in rows)
    functions, pstr = [], set()
    for row in rows:
        name, kind, dist = row[col["name"]], row[col["kind"]], row[col["distance"]]
        rty, _, rloc = row[col["returns"]].partition(":")
        if not kind.startswith("pascal_"):
            skipped["not_pascal"] += 1
            continue
        if row[col["reviewer"]] != REVIEWED:
            skipped["unreviewed"] += 1
            continue
        if validation.get(name, ("",))[0] != "pass":
            skipped["unvalidated"] += 1
            continue
        if dist not in CONVENTION:
            skipped["no_distance"] += 1
            continue
        if not keep_shared_base_names and bases[name.rsplit(".", 1)[-1]] > 1:
            skipped["base_name_not_unique"] += 1
            continue
        if rty and rloc not in EXPRESSIBLE_RETURNS and not rloc.startswith("stack+"):
            skipped["return_not_expressible"] += 1
            continue
        unit, base = name.split(".") if name.count(".") == 1 else ("", "")
        if not unit or not base:
            raise ValueError(f"{name}: not Unit.Name")
        params = [{"name": n, "type": t, "offset": int(loc.removeprefix("stack+")),
                   "size": type_bytes(t)} for n, t, loc in split_items(row[col["params"]])]
        params.sort(key=lambda p: p["offset"])
        if rty and not type_ok(rty):
            raise ValueError(f"{name}: result type {rty!r} is not a known type")
        # the parameter-order note first, then the string-result note
        comment = f"{C_ORDER_NOTE} Source: {row[col['source']]}."
        if rloc.startswith("stack+"):
            params.append({"name": RESULT_PARAM, "type": rty,
                           "offset": int(rloc.removeprefix("stack+")), "size": type_bytes(rty)})
            comment += f" {RESULT_NOTE}"
        offs = [p["offset"] for p in params]
        if any(b <= a for a, b in zip(offs, offs[1:])):
            raise ValueError(f"{name}: stack offsets do not strictly increase in C order: {offs}")
        if ghidra_stack_offsets(params, dist) != offs:
            skipped["storage_not_expressible"] += 1
            continue
        for t in [p["type"] for p in params] + [rty]:
            pstr |= _pstrings(t)
        # a string result is the `__result` parameter only; the return stays void, since
        # no source says the routine also hands the pointer back in DX:AX
        functions.append({"fid_name": name, "unit": unit, "name": base,
                          "convention": CONVENTION[dist], "params": params,
                          "returns": "" if rloc.startswith("stack+") else rty,
                          "comment": comment})
    return {"slug": slug, "version": SLUG_LIBRARY[slug],
            "category": f"/TP-RTL/{SLUG_LIBRARY[slug]}", "fidbs": pairs,
            "pairing": "Pairs with " + "; ".join(f"FidDb {p['file']} sha256 {p['sha256']}"
                                                  for p in pairs) + ".",
            "pstrings": sorted(pstr), "structures": _structures(struct_rows),
            "functions": functions, "skipped": skipped}


# --- the prototype sidecar ----------------------------------------------------------------

SIDECAR_FORMAT = "tp-fidb prototypes sidecar 1"
STACKSHIFT = {"far": 4, "near": 2}
# a pattern other than tp_real48 gets a convention only when this many rows share it
CONVENTION_MIN_ROWS = 3
REAL48_CONVENTION = "tp_real48"
_REAL48_PATTERN = ("far", ((6, "DX:BX:AX"),), (6, "DX:BX:AX"))
# register rows with a distance and no pattern convention: no pentries, only the return
# address size and the unaffected list, so a caller's stack accounting is right (`unknown`
# would take the default model's stackshift, the near 2, for a RETF routine as well)
REG_CONVENTION = {"far": "tp_reg_far", "near": "tp_reg_near"}
# By convention: Turbo Pascal's documented rule for assembler routines is that they preserve
# BP, SP, SS and DS; CS is preserved by any routine that returns. Every generated
# convention claims these.
BASE_UNAFFECTED = ["SP", "BP", "SS", "DS", "CS"]
# Further registers a pattern convention claims, with the members whose source was read for
# it. A convention whose members are not all in that set claims the base list only.
REVIEWED_UNAFFECTED = {
    # the F48F/FP48 bodies never write ES or DF (reviewed)
    "tp_real48": (["ES", "DF"], {"System.RArcTan", "System.RExp", "System.RFrac",
                                 "System.RInt", "System.RLn", "System.RSin", "System.RSqrt"}),
    # CRT.ASM WriteChar pushes/pops BX, CX, DX and ES and its Video helper SI, DI, BP and
    # ES; MAIN.ASM PrintChar writes DL and AH only, PrintDec also CL (both trees)
    "tp_al_near": (["BX", "SI", "DI", "ES"], {"Crt.WriteChar", "System.PrintChar",
                                               "System.PrintDec"}),
}
_FAMILY = {"AL": "AX", "AH": "AX", "BL": "BX", "BH": "BX", "CL": "CX", "CH": "CX",
           "DL": "DX", "DH": "DX"}


def _reg_bytes(reg: str) -> int:
    return 1 if reg in _BYTE_REGS else 2


def _storage(name: str, ty: str, loc: str) -> dict:
    """{stack: N} (the entry offset; the return address at 0) or {registers: [...]} (most
    significant first, as the table writes them). The registers must hold exactly the
    type's bytes."""
    if loc.startswith("stack+"):
        return {"stack": int(loc.removeprefix("stack+"))}
    regs = loc.split(":")
    if sum(_reg_bytes(r) for r in regs) != type_bytes(ty):
        raise ValueError(f"{name}: {ty} ({type_bytes(ty)} bytes) does not fill {loc}")
    return {"registers": regs}


def _pentries(items: list[tuple[int, str]], indent: str, low_first: bool = False) -> list[str]:
    """`<pentry>`s for (size, location) items in order. A register pair or triple becomes a
    join entry, preceded by a single-register entry for each piece not yet listed:
    ParamEntry.resolveJoin refuses a join that overlaps no earlier entry ("<pentry> join must
    overlap at least one previous entry"). `low_first` lists those pieces least significant
    first (the output list: a small result lands in AX, as in the stock conventions)."""
    out, seen = [], set()
    for size, loc in items:
        regs = loc.split(":")
        for r in (regs[::-1] if low_first else regs) if len(regs) > 1 else []:
            if r not in seen:
                seen.add(r)
                out.append(f'{indent}<pentry minsize="1" maxsize="{_reg_bytes(r)}">'
                           f'<register name="{r}"/></pentry>')
        if len(regs) == 1:
            seen.add(regs[0])
            out.append(f'{indent}<pentry minsize="1" maxsize="{size}">'
                       f'<register name="{regs[0]}"/></pentry>')
        else:
            pieces = " ".join(f'piece{i}="{r}"' for i, r in enumerate(regs, 1))
            low = size - _reg_bytes(regs[-1]) + 1
            out.append(f'{indent}<pentry minsize="{low}" maxsize="{size}">'
                       f'<addr space="join" {pieces}/></pentry>')
    return out


def convention_xml(name: str, pattern: tuple, clobbers: list[str],
                   unaffected: list[str] = BASE_UNAFFECTED) -> str:
    """The cspec `<prototype>` of a register pattern (distance, ((size, loc), ...),
    (size, loc) | None; no params and no result for tp_reg_far/near). extrapop is
    `unknown`, as in the stock x86-16 conventions; stackshift is the return address size.
    `unaffected` (BASE_UNAFFECTED plus any reviewed extras) loses any register the result
    or `clobbers` (the members' agreed clobbers, possibly empty: `killedbycall`) write."""
    dist, params, ret = pattern
    written = {_FAMILY.get(r, r) for r in clobbers}
    if ret:
        written |= {_FAMILY.get(r, r) for r in ret[1].split(":")}
    keep = [r for r in unaffected if _FAMILY.get(r, r) not in written]
    lines = [f'<prototype name="{name}" extrapop="unknown" stackshift="{STACKSHIFT[dist]}">',
             "  <input>", *_pentries(list(params), "    "), "  </input>",
             "  <output>", *_pentries([ret] if ret else [], "    ", low_first=True),
             "  </output>",
             "  <unaffected>", *[f'    <register name="{r}"/>' for r in keep], "  </unaffected>"]
    if clobbers:
        lines += ["  <killedbycall>",
                  *[f'    <register name="{r}"/>' for r in clobbers], "  </killedbycall>"]
    lines.append("</prototype>")
    return "\n".join(lines) + "\n"


def _convention_name(pattern: tuple) -> str:
    if pattern == _REAL48_PATTERN:
        return REAL48_CONVENTION
    dist, params, ret = pattern
    word = "_".join(loc.replace(":", "").lower() for _, loc in params)
    if ret:
        word += "_to_" + ret[1].replace(":", "").lower()
    return f"tp_{word}_{dist}"


def sidecar(slug: str, rows: list[list[str]], struct_rows: list[tuple[str, str, int, int]],
            validation: dict[str, tuple[str, str]], fidbs: list[Path], allowed_dir: Path,
            table_sha256: str, relations: list[dict] | None = None) -> dict:
    """The input of ApplyTpPrototypes.java for one slug: every reviewed row of kind
    `pascal_*` or `register` whose name passed validation, with exact storage. Unlike
    gdt-spec it keeps the rows Ghidra's stock conventions cannot hold (Real48 results,
    4-byte params at 2-mod-4 offsets, register rows, rows with no distance).

    Per function: params in Pascal order (the table's; a pascal row's stack offsets must
    strictly decrease), each `{stack: N}` (entry offset, measured equal to Ghidra's stack
    offset for these functions) or `{registers: [...]}`; a string result becomes the first
    parameter `__result` at its slot with a void return (`returns` None); `purge` =
    `param_bytes` for a pascal row with a distance (the result pointer is not popped), else
    None; `convention` = __stdcall16far/near for a pascal row with a distance, the register
    pattern's convention (with `fallback` tp_reg_far/near, used if Ghidra rejects it),
    tp_reg_far/near for any other register row with a distance, or None (keep the
    function's own) for a row with no distance. Never `unknown`: its default model is the
    near one, whose stackshift 2 is wrong for a RETF routine. flags_out and clobbers are
    carried, not applied.

    `conventions`: one per register pattern (distance, param sizes and locations, result
    size and location) of rows with a distance: tp_real48 (Real48 in DX:BX:AX, the same
    out, far) whenever it occurs, any other pattern when `CONVENTION_MIN_ROWS` rows share
    it; plus tp_reg_far and tp_reg_near (no pentries) always. `clobbers` reach a
    convention's killedbycall only when every member states the same non-empty, non-`none`
    list. Unaffected: BASE_UNAFFECTED, plus REVIEWED_UNAFFECTED's extras when every member
    was checked. Raises ValueError as gdt-spec does (pairing, stale or unknown validation
    rows), on storage that does not fit, and on a location kind the row kind does not
    allow.

    `relations` (derived names; relations.sidecar_relations: the shipping rows of
    data/reports/relations-<slug>.csv) becomes the optional `relations` key, written only when
    given. The format string is unchanged: an older ApplyTpPrototypes ignores the key."""
    pairs = fidb_pairs(slug, fidbs, allowed_dir)
    check_validation(slug, rows, validation)
    if not re.fullmatch(r"[0-9a-f]{64}", table_sha256):
        raise ValueError(f"table sha256 {table_sha256!r} is not 64 lower-case hex digits")
    col = {h: i for i, h in enumerate(PROTO_HEADER)}
    skipped = dict.fromkeys(("unvalidated", "unreviewed", "unknown"), 0)
    functions, pstr, members = [], set(), {}
    for row in rows:
        name, kind, dist = row[col["name"]], row[col["kind"]], row[col["distance"]]
        if kind == "unknown":
            skipped["unknown"] += 1
            continue
        if row[col["reviewer"]] != REVIEWED:
            skipped["unreviewed"] += 1
            continue
        if validation.get(name, ("",))[0] != "pass":
            skipped["unvalidated"] += 1
            continue
        items = split_items(row[col["params"]])
        rty, _, rloc = row[col["returns"]].partition(":")
        params = [{"name": n, "type": t, "size": type_bytes(t), "storage": _storage(name, t, loc)}
                  for n, t, loc in items]
        want = "stack" if kind.startswith("pascal_") else "registers"
        if any(want not in p["storage"] for p in params):
            raise ValueError(f"{name}: a {kind} row needs {want} locations for its parameters")
        returns = None
        if rloc.startswith("stack+"):
            params.insert(0, {"name": RESULT_PARAM, "type": rty, "size": type_bytes(rty),
                              "storage": _storage(name, rty, rloc)})
        elif rty:
            returns = {"type": rty, "size": type_bytes(rty), "storage": _storage(name, rty, rloc)}
        # convention None: keep the function's own (no distance, so no stackshift is known)
        purge, convention, fallback = None, None, None
        if kind.startswith("pascal_"):
            offs = [p["storage"]["stack"] for p in params]
            if any(b >= a for a, b in zip(offs, offs[1:])):
                raise ValueError(f"{name}: stack offsets not in Pascal order (strictly "
                                 f"decreasing): {offs}")
            if dist in CONVENTION:
                purge = param_bytes(kind, row[col["params"]], row[col["returns"]])
                convention = CONVENTION[dist]
        elif dist in STACKSHIFT:
            if returns and "registers" not in returns["storage"]:
                raise ValueError(f"{name}: a register row needs a register result")
            convention = REG_CONVENTION[dist]
            pattern = (dist, tuple((p["size"], ":".join(p["storage"]["registers"]))
                                   for p in params),
                       (returns["size"], ":".join(returns["storage"]["registers"]))
                       if returns else None)
            if params or returns:   # nothing in or out: the plain convention is all of it
                members.setdefault(pattern, []).append(len(functions))
        for t in [p["type"] for p in params] + [rty]:
            pstr |= _pstrings(t)
        functions.append({
            "name": name, "kind": kind, "distance": dist, "convention": convention,
            "fallback": fallback, "purge": purge, "params": params, "returns": returns,
            "flags_out": [f for f in row[col["flags_out"]].split(";") if f],
            "clobbers": [c for c in row[col["clobbers"]].split(";") if c],
            "source": row[col["source"]], "source_kind": row[col["source_kind"]],
            "row_sha": row_sha(row[col["params"]], row[col["returns"]], dist, kind)})
    conventions = []
    for pattern, idx in members.items():
        cname = _convention_name(pattern)
        if cname != REAL48_CONVENTION and len(idx) < CONVENTION_MIN_ROWS:
            continue
        clob = {tuple(functions[i]["clobbers"]) for i in idx}
        agreed = list(clob.pop()) if len(clob) == 1 else []
        if agreed == ["none"]:
            agreed = []
        names = {functions[i]["name"] for i in idx}
        extra, checked = REVIEWED_UNAFFECTED.get(cname, ([], set()))
        unaffected = BASE_UNAFFECTED + (extra if names <= checked else [])
        for i in idx:
            # if Ghidra rejects the pattern's convention, the distance's plain one
            functions[i]["convention"], functions[i]["fallback"] = cname, REG_CONVENTION[pattern[0]]
        conventions.append({"name": cname, "functions": sorted(names),
                            "xml": convention_xml(cname, pattern, agreed, unaffected)})
    for dist, cname in REG_CONVENTION.items():
        conventions.append({"name": cname, "functions": sorted(
            f["name"] for f in functions if f["convention"] == cname),
            "xml": convention_xml(cname, (dist, (), None), [])})
    names = [c["name"] for c in conventions]
    if len(set(names)) != len(names):
        raise ValueError(f"two register patterns share a convention name: {names}")
    out = {"format": SIDECAR_FORMAT, "slug": slug, "library": SLUG_LIBRARY[slug],
           "category": f"/TP-RTL/{SLUG_LIBRARY[slug]}", "fidbs": pairs,
           "table_sha256": table_sha256, "pstrings": sorted(pstr),
           "structures": _structures(struct_rows),
           "conventions": sorted(conventions, key=lambda c: c["name"]),
           "functions": functions, "skipped": skipped}
    if relations is not None:
        out["relations"] = relations
    return out


# --- validation on the probes -------------------------------------------------------------
# The validation step that wrote data/reports/validation-<slug>.csv is not shipped: it wrote a
# spec (validate_spec), ran a Ghidra script over the probe programs of the slug (read-only),
# read the per-(row, program, check) lines back (read_checks) and applied the pass rule
# (validation_rows). These helpers stay because the tests pin the rule.

VALIDATE_FORMAT = "tp-fidb validation spec 1"
CHECKS_HEADER = ["name", "program", "check", "result", "detail"]
CHECK_RESULTS = ("pass", "fail", "absent")
VALIDATED_KINDS = ("pascal_far", "pascal_near", "register")
# columns after VALIDATION_HEADER (read_validation ignores them): programs holding the row /
# programs run, and every failed check as `check@program: detail`
VALIDATION_DETAIL = ["held", "failed"]


def location_registers(loc: str) -> list[str]:
    """The registers of a table location, most significant first; [] for a stack slot."""
    if not loc or loc.startswith("stack+"):
        return []
    return loc.split(":")


def _validated_rows(rows: list[list[str]]) -> list[list[str]]:
    col = {h: i for i, h in enumerate(PROTO_HEADER)}
    return [r for r in rows
            if r[col["reviewer"]] == REVIEWED and r[col["kind"]] in VALIDATED_KINDS]


def validate_spec(slug: str, rows: list[list[str]], callees: set[str]) -> dict:
    """The input of the (unshipped) validation script: every reviewed `pascal_*` / `register` row with
    the bytes its returns must pop (`param_bytes`; 0 for a register row), its `in` registers
    (a register row's parameter locations) and its `out` registers (the result location, if
    a register one). `callees`: the register rows counted as validated at CALL sites (the
    driver's fixed point); each must be a reviewed register row of `rows`."""
    col = {h: i for i, h in enumerate(PROTO_HEADER)}
    out, cal = [], {}
    for r in _validated_rows(rows):
        name, kind = r[col["name"]], r[col["kind"]]
        params, returns = r[col["params"]], r[col["returns"]]
        pascal = kind != "register"
        ins = [] if pascal else [g for _, _, loc in split_items(params)
                                 for g in location_registers(loc)]
        outs = location_registers(returns.split(":", 1)[1]) if returns else []
        out.append({"name": name, "kind": kind, "distance": r[col["distance"]],
                    "bytes": param_bytes(kind, params, returns) if pascal else 0,
                    "in": ins, "out": outs})
        if name in callees and not pascal:
            cal[name] = {"in": ins, "out": outs}
    if set(callees) - set(cal):
        raise ValueError(f"callees that are not reviewed register rows: "
                         f"{sorted(set(callees) - set(cal))}")
    return {"format": VALIDATE_FORMAT, "slug": slug, "library": SLUG_LIBRARY[slug],
            "callees": dict(sorted(cal.items())), "rows": out}


def read_checks(path: Path) -> list[dict]:
    """The lines the validation script appended (header CHECKS_HEADER)."""
    with open(path, newline="") as f:
        r = csv.DictReader(f)
        if r.fieldnames != CHECKS_HEADER:
            raise ValueError(f"{path}: header is not {','.join(CHECKS_HEADER)}")
        out = []
        for n, row in enumerate(r, 2):
            if row["result"] not in CHECK_RESULTS or None in row.values():
                raise ValueError(f"{path}:{n}: bad line (result {row['result']!r})")
            out.append(dict(row))
    return out


def validation_rows(slug: str, rows: list[list[str]], checks: list[dict],
                    programs: list[str]) -> list[list[str]]:
    """The validation CSV rows (VALIDATION_HEADER + VALIDATION_DETAIL) of every reviewed
    `pascal_*` / `register` row. The pass rule: a row passes when every check passes in
    every program that holds it, and at least one program holds it (a program whose only
    line for it is `present,absent` does not hold it). Raises ValueError when a (row,
    program) pair has no line, or a line names a row or program not asked for."""
    col = {h: i for i, h in enumerate(PROTO_HEADER)}
    want = _validated_rows(rows)
    names = {r[col["name"]] for r in want}
    seen: dict[tuple[str, str], list[dict]] = {}
    for c in checks:
        if c["name"] not in names or c["program"] not in programs:
            raise ValueError(f"check line for {c['name']} in {c['program']}, not asked for")
        seen.setdefault((c["name"], c["program"]), []).append(c)
    out = []
    for r in want:
        name = r[col["name"]]
        held, failed = 0, []
        for p in programs:
            lines = seen.get((name, p))
            if not lines:
                raise ValueError(f"no check line for {name} in {p}")
            if any(c["result"] == "absent" for c in lines):
                continue
            held += 1
            failed += [f"{c['check']}@{p}: {c['detail']}" for c in lines
                       if c["result"] != "pass"]
        status = "pass" if held and not failed else "fail"
        detail = "; ".join(failed) if held else "absent in every program"
        out.append([slug, name, status, row_sha(r[col["params"]], r[col["returns"]],
                                                r[col["distance"]], r[col["kind"]]),
                    f"{held}/{len(programs)}", detail])
    return out


def write_validation(vrows: list[list[str]], path: Path) -> None:
    with open(path, "x", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(VALIDATION_HEADER + VALIDATION_DETAIL)
        w.writerows(vrows)


def index_programs(rep: Path, folder: str) -> list[str]:
    """The program files directly in `folder` of a Ghidra project, from its
    `<name>.rep/idata/~index.dat` (folder lines start with `/`, file lines with two spaces
    and `id:name:fileid`)."""
    cur, out = None, []
    for line in (rep / "idata" / "~index.dat").read_text(encoding="utf-8").splitlines():
        if line.startswith("/"):
            cur = line
        elif line.startswith("  ") and cur == folder:
            out.append(line.strip().split(":")[1])
    return out
