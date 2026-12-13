"""rtlsrc: label and instruction index of the BP/TP RTL's ASM source.

Why it exists: tp-fidb names RTL routines from the labels of Borland's RTL source, and needs
those labels placed in compiled code. That takes more than `rtlnames.asm_code_labels` (code
labels at column 0): the source has to be read as the assembler read it, for real mode only
(`WindowsVersion = DPMIVersion = 0`, `_Windows_`/`_DPMI_` undefined), so a label in a branch
that is false for real mode is not indexed, and the `ENTRY`/`EXIT` macros of SE.ASM are
expanded to the instructions they assemble to (so an instruction stream can be compared with
disassembled code). Only statements inside a code segment (`CODE SEGMENT`, or a segment whose
class is 'CODE') count.

Label kinds: `public` (named in a PUBLIC statement), `internal` (other code label), `data`
(followed by DB/DW/DD/DQ/DT, or `LABEL BYTE|WORD|...`), `local` (`@@n`). A data label is never
`public`: data wins. Exception: a label followed by a lone `DB` whose comment names an
instruction (`DB 0B8H ;MOV AX,imm`, the skip-byte trick: the byte is an opcode that swallows
the following instruction's operand) is a code entry: kind `public`, `skipbyte=True`.
`Label.directive` is also `bare` for `Name DB ...` written without a colon.
`order` is the 0-based position of the label among all labels of its module (any kind), in
source order. `Label.directive` (`colon`/`PROC`/`LABEL`/`bare`) records how the label was written.
`ENTRY`/`EXIT` expansion: `EXIT` without operand emits `RETF 0`/`RET 0` literally, as the macro
text reads; whether the assembler encoded that as the imm16 form is UNVERIFIED (the validation on
the probes checked it against the assembled code).

`AsmModule.data_before` gives the bytes of data (DB/DW/DD/DQ/DT, as their operands count:
strings, `n DUP (...)`) the code segment holds between consecutive instructions, so an aligner
can step over them; padding (EVEN/ALIGN/ORG) or an operand not understood makes it None.

Instruction mnemonics are canonicalised to the spelling `ndisasm` prints (`CANON`), and a REP
prefix is folded into the mnemonic (`REP STOSW`, `REPE CMPSB`). Instructions expanded from
ENTRY/EXIT carry the line of the ENTRY/EXIT statement. DB/DW/... emit no instruction.

A skip-byte label also emits a `DB` pseudo-instruction (it carries the label, so the stream
records the 1-byte entry offset). `RET`/`RET n` inside a `PROC FAR` is `RETF`; `RETN` stays near.
REP/REPE/REPZ before CMPS*/SCAS* is `REPE`; REP/REPE/REPZ before MOVS*/STOS*/LODS* is `REP`
(the same F3 byte), as ndisasm prints them. REPNE/REPNZ stays `REPNE`.

An `AsmProc` exists for every non-local code label. `ARG` declarations are collected and
assigned to the label current at the next `ENTRY` (`args`: name and size; `arg_decls`: name,
TYPE, count and source line, for the prototype table). The `In`/`Out`/`Uses` comment block is the
contiguous run of `;` lines (blank lines allowed between it and the label) just above the label.
"""
import re
from dataclasses import dataclass, field
from pathlib import Path

from .rtlnames import asm_publics

REAL_MODE = {"WindowsVersion": 0, "DPMIVersion": 0}

CANON: dict[str, str] = {
    "JE": "JZ", "JZ": "JZ", "JNE": "JNZ", "JNZ": "JNZ",
    "JBE": "JNA", "JNA": "JNA", "JA": "JA", "JNBE": "JA",
    "JB": "JC", "JNAE": "JC", "JC": "JC", "JAE": "JNC", "JNB": "JNC", "JNC": "JNC",
    "JL": "JL", "JNGE": "JL", "JGE": "JNL", "JNL": "JNL",
    "JLE": "JNG", "JNG": "JNG", "JG": "JG", "JNLE": "JG",
    "JP": "JPE", "JPE": "JPE", "JNP": "JPO", "JPO": "JPO",
    "LOOPZ": "LOOPE", "LOOPE": "LOOPE", "LOOPNZ": "LOOPNE", "LOOPNE": "LOOPNE",
    "RETN": "RET", "SAL": "SHL",
    "REP": "REP", "REPE": "REPE", "REPZ": "REPE", "REPNE": "REPNE", "REPNZ": "REPNE",
    "XLAT": "XLATB", "FWAIT": "WAIT",
}
_PREFIXES = {"REP", "REPE", "REPZ", "REPNE", "REPNZ"}


def canon(mnemonic: str) -> str:
    m = mnemonic.upper()
    return CANON.get(m, m)


@dataclass
class Label:
    module: str
    name: str
    line: int
    kind: str          # public | internal | data | local
    order: int
    directive: str = "colon"   # colon | PROC | LABEL | bare
    skipbyte: bool = False     # code entry spelled as a lone DB opcode byte


@dataclass
class SrcInstr:
    mnemonic: str
    operands: str
    line: int
    labels: tuple[str, ...] = ()


@dataclass
class AsmProc:
    label: str
    line: int
    frame: str | None = None
    args: list[tuple[str, int]] = field(default_factory=list)
    # the same ARGs as declared: (name, TYPE as written upper-case, count, source line)
    arg_decls: list[tuple[str, str, int, int]] = field(default_factory=list)
    exit_bytes: int | None = None
    comment_in: list[str] = field(default_factory=list)
    comment_out: list[str] = field(default_factory=list)
    uses: list[str] = field(default_factory=list)
    comment_lines: tuple[int, int] | None = None


@dataclass
class AsmModule:
    module: str
    labels: list[Label]
    instrs: list[SrcInstr]
    procs: list[AsmProc]
    # {k: bytes of data emitted in the code segment between instruction k-1 (the segment
    # start for k = 0) and instruction k}; None = not known (an operand not understood, or
    # EVEN/ALIGN/ORG in between). Only indices with data (or padding) appear.
    data_before: dict[int, int | None] = field(default_factory=dict)
    # {k: the bytes of that data} when every operand is a literal (numbers, DB strings,
    # `n DUP (literal)`), else None; same keys as data_before
    data_values: dict[int, bytes | None] = field(default_factory=dict)


_TYPE_SIZE = {"BYTE": 1, "WORD": 2, "DWORD": 4, "QWORD": 8, "TBYTE": 10, "FWORD": 6}
_DATA_DIRS = {"DB", "DW", "DD", "DQ", "DT"}
_QUIET = {"ARG", "LOC", "PUBLIC", "EXTRN", "EXTERN", "ASSUME", "INCLUDE", "TITLE", "LOCALS",
          "END", "NAME", "PAGE", "ORG", "EVEN", "ALIGN", "ENDP", "ENDS", "EMUL", "NOEMUL"}
_NAME = r"[A-Za-z_@$?][\w@$?]*"
_COLON = re.compile(rf"^\s*({_NAME}):(?!:)\s*(.*)$")
_NAMED = re.compile(rf"^\s*({_NAME})\s+(\S+)\s*(.*)$")
_BASE = {"sfFar": 1, "sfMarkBP": 2, "sfSaveDS": 4, "sfInitDS": 8, "sfDefault": 0}


_DATA_SIZE = {"DB": 1, "DW": 2, "DD": 4, "DQ": 8, "DT": 10}


def _split_items(s: str) -> list[str] | None:
    items, cur, q, depth = [], "", None, 0
    for ch in s:
        if q:
            cur += ch
            if ch == q:
                q = None
        elif ch in "'\"":
            q = ch
            cur += ch
        elif ch == "(":
            depth += 1
            cur += ch
        elif ch == ")":
            depth -= 1
            cur += ch
        elif ch == "," and depth == 0:
            items.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if q or depth:
        return None
    items.append(cur.strip())
    return items


def _num(tok: str) -> int | None:
    m = re.fullmatch(r"([0-9][0-9A-F]*)H|(\d+)", tok.strip(), re.I)
    if m is None:
        return None
    return int(m[1], 16) if m[1] else int(m[2])


def _item_count(item: str, unit: int) -> int | None:
    """Elements (of `unit` bytes) one operand of a data directive emits."""
    if not item:
        return None
    m = re.fullmatch(r"(\S+)\s+DUP\s*\((.*)\)", item, re.I)
    if m:
        n = _num(m[1])
        inner = _split_items(m[2])
        if n is None or inner is None:
            return None
        cs = [_item_count(x, unit) for x in inner]
        return None if None in cs else n * sum(cs)
    if item[0] in "'\"" and len(item) >= 2 and item[-1] == item[0]:
        return len(item) - 2 if unit == 1 else 1
    if "'" in item or '"' in item:
        return None
    return 1


def _item_bytes(item: str, unit: int) -> bytes | None:
    """The bytes one operand emits when it is a literal, else None."""
    m = re.fullmatch(r"(\S+)\s+DUP\s*\((.*)\)", item, re.I)
    if m:
        n = _num(m[1])
        inner = _split_items(m[2])
        if n is None or inner is None:
            return None
        bs = [_item_bytes(x, unit) for x in inner]
        return None if None in bs else n * b"".join(bs)
    if unit == 1 and len(item) >= 2 and item[0] in "'\"" and item[-1] == item[0]:
        return item[1:-1].encode("latin-1")
    neg = item.startswith("-")
    v = _num(item[1:] if neg else item)
    if v is None or unit > 4:
        return None
    if neg:
        v = -v
    if not -(1 << (8 * unit - 1)) <= v < (1 << (8 * unit)):
        return None
    return (v & ((1 << (8 * unit)) - 1)).to_bytes(unit, "little")


def data_literal(directive: str, operands: str) -> bytes | None:
    """The bytes one DB/DW/DD statement emits when all its operands are literals, else None."""
    unit = _DATA_SIZE[directive.upper()]
    items = _split_items(operands)
    if items is None:
        return None
    bs = [_item_bytes(x, unit) for x in items]
    return None if None in bs else b"".join(bs)


def data_size(directive: str, operands: str) -> int | None:
    """Bytes one DB/DW/DD/DQ/DT statement emits; None when an operand is not understood."""
    unit = _DATA_SIZE[directive.upper()]
    items = _split_items(operands)
    if items is None:
        return None
    cs = [_item_count(x, unit) for x in items]
    return None if None in cs else unit * sum(cs)


def _fold_prefix(pre: str, nxt: str) -> str:
    """`REP STOSW` etc.: the F3 prefix reads REPE before the comparing string ops (CMPS/SCAS)
    and REP before the others (MOVS/STOS/LODS), whichever spelling the source used, as ndisasm
    prints it. F2 (REPNE) is spelled one way only."""
    if pre in ("REP", "REPE"):
        if nxt.startswith(("CMPS", "SCAS")):
            pre = "REPE"
        elif nxt.startswith(("MOVS", "STOS", "LODS")):
            pre = "REP"
    return pre + " " + nxt


def _strip_comment(line: str) -> str:
    q = None
    for i, ch in enumerate(line):
        if q:
            if ch == q:
                q = None
        elif ch in "'\"":
            q = ch
        elif ch == ";":
            return line[:i]
    return line


def _eval(expr: str, env: dict[str, int]) -> int:
    """MASM-style integer expression: NOT/AND/OR/XOR are bitwise; unknown symbols are 0."""
    low = {k.upper(): v for k, v in env.items()}

    def sym(m: re.Match) -> str:
        w = m[0].upper()
        if w == "NOT":
            return "~"
        if w == "AND":
            return "&"
        if w == "OR":
            return "|"
        if w == "XOR":
            return "^"
        if re.fullmatch(r"[0-9][0-9A-Fa-f]*[Hh]", m[0]):
            return str(int(m[0][:-1], 16))
        if re.fullmatch(r"\d+", m[0]):
            return m[0]
        return str(low.get(w, 0))

    py = re.sub(r"[A-Za-z_@$?0-9][\w@$?]*", sym, expr)
    if not re.fullmatch(r"[\s0-9~&|^()+\-*]*", py):
        raise ValueError(f"unsupported expression {expr!r}")
    return eval(py, {"__builtins__": {}}, {})  # noqa: S307  (charset-checked above)


def _comment_sections(lines: list[str]) -> tuple[list[str], list[str], list[str]]:
    cin: list[str] = []
    out: list[str] = []
    uses: list[str] = []
    cur = None
    for ln in lines:
        body = ln.lstrip()[1:]
        m = re.match(r"\s*(In|Out|Uses)\b[ \t:]*(.*)$", body, re.I)
        if m and (body[:1] in ("", " ", "\t")) and re.match(r"\s", body):
            key = m[1].lower()
            cur = {"in": cin, "out": out, "uses": uses}[key]
            text = m[2].strip()
            if text:
                cur.append(text)
        elif cur is not None and re.match(r"(\t| {2,})\S", body):
            cur.append(body.strip())
        else:
            cur = None
    flat: list[str] = []
    for u in uses:
        flat += [x.strip() for x in u.split(",") if x.strip()]
    return cin, out, flat


def parse_asm(text: str, module: str, defines: dict[str, int] = REAL_MODE) -> AsmModule:
    env = dict(defines)
    publics = {p.upper() for p in asm_publics(text)}
    labels: list[Label] = []
    instrs: list[SrcInstr] = []
    procs: list[AsmProc] = []
    # conditional stack: (parent_active, this_branch_taken)
    stack: list[tuple[bool, bool]] = []
    active = True
    in_code = False
    in_macro = False
    cblock: list[tuple[int, str]] = []
    after_blank = False
    pending: list[Label] = []        # labels whose kind is not decided yet
    names_before: list[str] = []     # labels immediately before the next instruction
    pend_prefix: str | None = None
    data_before: dict[int, int | None] = {}
    data_values: dict[int, bytes | None] = {}
    pend_data: int | None = 0
    pend_vals: bytes | None = b""
    pend_args: list[tuple[str, int]] = []
    pend_decls: list[tuple[str, str, int, int]] = []
    cur_proc: AsmProc | None = None
    st = {"AP": 0, "LP": 0, "LF": 0, "SF": 0}
    exit_done = False
    proc_far = False

    def emit(mn: str, ops: str, line: int) -> None:
        nonlocal names_before, pend_data, pend_vals
        if pend_data != 0:
            data_before[len(instrs)] = pend_data
            data_values[len(instrs)] = pend_vals if pend_data is not None else None
            pend_data = 0
        pend_vals = b""
        instrs.append(SrcInstr(mn, ops, line, tuple(names_before)))
        names_before = []

    def decide(kind: str | None) -> None:
        for lab in pending:
            if kind == "data":
                lab.kind = "data"
            elif kind == "skipbyte":
                lab.kind = "public"
                lab.skipbyte = True
        pending.clear()

    def add_label(name: str, line: int, directive: str, kind: str) -> None:
        nonlocal cur_proc, cblock
        lab = Label(module, name, line, kind, len(labels), directive)
        labels.append(lab)
        names_before.append(name)
        if kind == "local":
            return
        pending.append(lab)
        proc = AsmProc(name, line)
        if cblock:
            proc.comment_lines = (cblock[0][0], cblock[-1][0])
            proc.comment_in, proc.comment_out, proc.uses = _comment_sections(
                [t for _, t in cblock])
        procs.append(proc)
        cur_proc = proc

    def fix_public() -> None:
        for lab in labels:
            if lab.kind == "internal" and lab.name.upper() in publics:
                lab.kind = "public"

    for n, raw in enumerate(text.replace("\r", "").split("\n"), 1):
        code = _strip_comment(raw)
        stripped = code.strip()
        if not stripped:
            if raw.strip().startswith(";"):
                if active and in_code:
                    if after_blank:
                        cblock = []
                    cblock.append((n, raw.strip()))
                    after_blank = False
            elif not raw.strip():
                after_blank = True
            continue
        # conditionals and macro bodies
        word = stripped.split(None, 1)
        w0 = word[0].upper()
        arg = word[1].strip() if len(word) > 1 else ""
        if w0 in ("IF", "IFE", "IFDEF", "IFNDEF", "IFB", "IFNB", "IFIDN", "IFIDNI"):
            if not in_macro:
                if w0 == "IF":
                    cond = bool(_eval(arg, env))
                elif w0 == "IFE":
                    cond = not _eval(arg, env)
                elif w0 == "IFDEF":
                    cond = arg.upper() in {k.upper() for k in env}
                elif w0 == "IFNDEF":
                    cond = arg.upper() not in {k.upper() for k in env}
                else:
                    raise ValueError(f"{module}:{n}: unsupported {w0}")
                stack.append((active, cond))
                active = active and cond
            continue
        if w0 == "ELSE" and not in_macro:
            if not stack:
                raise ValueError(f"{module}:{n}: ELSE without IF")
            parent, cond = stack[-1]
            stack[-1] = (parent, not cond)
            active = parent and not cond
            continue
        if w0 == "ENDIF" and not in_macro:
            if not stack:
                raise ValueError(f"{module}:{n}: ENDIF without IF")
            active = stack.pop()[0]
            continue
        if re.search(rf"^\s*{_NAME}\s+MACRO\b", code, re.I):
            in_macro = True
            continue
        if in_macro:
            if w0 == "ENDM":
                in_macro = False
            continue
        if not active:
            continue
        m = re.match(rf"^\s*({_NAME})\s+(SEGMENT|ENDS)\b\s*(.*)$", code, re.I)
        if m:
            if m[2].upper() == "SEGMENT":
                in_code = m[1].upper() == "CODE" or "'CODE'" in m[3].upper()
            else:
                in_code = False
            if pend_data:
                pend_data = None    # data at a segment's end: its place before a later
                # instruction is not known
            decide(None)
            continue
        if not in_code:
            continue
        # a statement inside the code segment: strip a leading label
        label_name = None
        directive = "colon"
        rest = stripped
        mc = _COLON.match(code)
        if mc:
            label_name, rest = mc[1], mc[2].strip()
        else:
            mn = _NAMED.match(code)
            if mn and mn[2].upper() in ("PROC", "LABEL"):
                label_name, directive = mn[1], mn[2].upper()
                rest = mn[3].strip()
                if directive == "LABEL":
                    ty = rest.split(None, 1)[0].upper() if rest else ""
                    if ty in _TYPE_SIZE:
                        rest = "DB"   # data label
                    else:
                        rest = ""
                else:
                    dist = rest.split(None, 1)[0].upper() if rest else ""
                    proc_far = dist == "FAR"
                    rest = ""
            elif mn and mn[2].upper() in ("ENDP", "ENDS"):
                if mn[2].upper() == "ENDP":
                    proc_far = False
                continue
            elif mn and mn[2].upper() in _DATA_DIRS:
                # `Name DB ...` without a colon: a data label (or a skip-byte entry)
                label_name, directive = mn[1], "bare"
                rest = f"{mn[2]} {mn[3]}".strip()
            elif mn and (mn[2].upper() == "EQU" or mn[2] == "="):
                # `Name EQU ...`: emits nothing, and does not disturb a pending label
                try:
                    env[mn[1]] = _eval(mn[3], env)
                except ValueError:
                    pass
                continue
            elif re.match(rf"^\s*({_NAME})\s*=\s*(.*)$", code):
                continue
        rw = rest.split(None, 1)
        r0 = rw[0].upper() if rw else ""
        rarg = rw[1].strip() if len(rw) > 1 else ""
        if label_name is not None:
            if label_name.startswith("@@"):
                kind = "local"
            else:
                kind = "internal"
            add_label(label_name, n, directive, kind)
            cblock = []
            after_blank = False
        if not rest:
            continue
        cblock = []
        after_blank = False
        if r0 in _DATA_DIRS:
            # `Name: DB 0B8H ;MOV AX,imm`: a lone opcode byte (the instruction named in
            # its comment) that makes the next instruction's operand: a code entry, not data
            skip = (r0 == "DB" and directive != "LABEL" and "," not in rarg
                    and re.match(r"\s*;\s*(MOV|CMP|TEST)\b", raw[len(code):], re.I) is not None)
            decide("skipbyte" if skip else "data")
            if skip:
                emit("DB", rarg, n)   # pseudo-instruction: records the 1-byte entry offset
            else:
                names_before.clear()
                size = 0 if directive == "LABEL" else data_size(r0, rarg)
                pend_data = None if size is None or pend_data is None else pend_data + size
                lit = b"" if directive == "LABEL" else data_literal(r0, rarg)
                pend_vals = None if lit is None or pend_vals is None else pend_vals + lit
            continue
        if r0 in ("ARG", "LOC"):
            parts = [p.strip() for p in rarg.split(",")]
            count = _eval(parts[2], env) if len(parts) > 2 else 1
            size = _TYPE_SIZE[parts[1].upper()] * count
            if r0 == "ARG":
                st["AP"] += size
                pend_args.append((parts[0], size))
                pend_decls.append((parts[0], parts[1].upper(), count, n))
            else:
                st["LP"] += size
            continue
        if r0 in ("EVEN", "ALIGN", "ORG"):
            pend_data = None    # padding of unknown size before the next instruction
        if r0 in _QUIET or r0.startswith("."):
            continue
        if r0 == "ENTRY":
            decide(None)
            sf_env = dict(_BASE)
            sf_env["WINFAR"] = 1 + (6 if _eval("WindowsVersion", env) else 0)
            sf_env.update(env)
            if not rarg:
                sf = 0
            elif rarg.upper() == "NEAR":
                sf = 0
            elif rarg.upper() == "FAR":
                sf = 1
            else:
                sf = _eval(rarg, sf_env)
            st["SF"] = sf
            if sf & 2:
                emit("INC", "BP", n)
            emit("PUSH", "BP", n)
            emit("MOV", "BP,SP", n)
            st["LF"] = -2 if sf & 4 else 0
            if sf & 4:
                emit("PUSH", "DS", n)
            if st["LP"]:
                emit("SUB", f"SP,{st['LP']}", n)
            if sf & 8:
                emit("PUSH", "DS", n)
                emit("PUSH", "SS", n)
                emit("POP", "DS", n)
            if cur_proc is not None:
                cur_proc.frame = "far" if sf & 1 else "near"
                cur_proc.args = list(pend_args)
                cur_proc.arg_decls = list(pend_decls)
                exit_done = False
            pend_args = []
            pend_decls = []
            continue
        if r0 == "EXIT":
            sf = st["SF"]
            if sf & 8:
                emit("POP", "DS", n)
            if st["LF"] - st["LP"]:
                emit("MOV", "SP,BP", n)
            emit("POP", "BP", n)
            if sf & 2:
                emit("DEC", "BP", n)
            if rarg:
                st["AP"] = _eval(rarg, env)
            emit("RETF" if sf & 1 else "RET", str(st["AP"]), n)
            if cur_proc is not None and not exit_done:
                cur_proc.exit_bytes = st["AP"]
                exit_done = True
            st["AP"] = 0
            st["LP"] = 0
            continue
        # a real instruction
        decide(None)
        ops = rarg
        mnem = canon(r0)
        if r0 in _PREFIXES:
            if rarg:
                p2 = rarg.split(None, 1)
                nxt = canon(p2[0])
                mnem = _fold_prefix(canon(r0), nxt)
                ops = p2[1].strip() if len(p2) > 1 else ""
            else:
                pend_prefix = canon(r0)
                continue
        elif pend_prefix:
            mnem = _fold_prefix(pend_prefix, mnem)
            pend_prefix = None
        if r0 == "RET" and proc_far:
            mnem = "RETF"   # RET in a FAR proc assembles as a far return; RETN stays near
        emit(mnem, ops, n)
    if stack:
        raise ValueError(f"{module}: unterminated IF")
    fix_public()
    return AsmModule(module, labels, instrs, procs, data_before, data_values)


def label_index(rtl: Path) -> list[Label]:
    """Labels of every *.ASM of the RTL tree but SE.ASM, sorted by (module, order)."""
    out: list[Label] = []
    for p in sorted(rtl.iterdir()):
        if p.suffix.upper() != ".ASM" or p.name.upper() == "SE.ASM":
            continue
        m = parse_asm(p.read_bytes().decode("latin-1"), p.stem.upper())
        out += m.labels
    out.sort(key=lambda lab: (lab.module, lab.order))
    return out


_OFFSET_OF = re.compile(r"\bOFFSET\s+(?:CS:)?([A-Z_?$][\w?$]*)", re.I)


def offset_operands(rtl: Path) -> dict[str, list[str]]:
    """{UPPER label: ["FILE.ASM:line", ...]} for every `OFFSET <label>` (or `OFFSET CS:<label>`)
    operand of an assembled instruction (real-mode conditionals) in the *.ASM of the RTL tree
    but SE.ASM. `@@` locals are left out (they never name a routine). The stored-offset seed rule
    (tpnames.rtlsrc_rows) asks this for the source's word that a label's offset is taken."""
    out: dict[str, list[str]] = {}
    for p in sorted(rtl.iterdir()):
        if p.suffix.upper() != ".ASM" or p.name.upper() == "SE.ASM":
            continue
        m = parse_asm(p.read_bytes().decode("latin-1"), p.stem.upper())
        for ins in m.instrs:
            for name in _OFFSET_OF.findall(ins.operands):
                if not name.startswith("@@"):
                    out.setdefault(name.upper(), []).append(f"{p.name.upper()}:{ins.line}")
    return out


# DOS set-vector sequences: DX = OFFSET handler, AX = 25h*256+vector (or
# AH = 25h and AL = vector), INT 21h
_DX_OFFSET = re.compile(r"^DX\s*,\s*OFFSET\s+(?:CS:)?([A-Z_?$][\w?$]*)\s*$", re.I)
# MASM radix: a number is decimal unless it ends in H (hex digits, a leading decimal digit)
_SETINT_AX = re.compile(r"^AX\s*,\s*(?:dosSetInt\s*\*\s*256\s*\+\s*(?:([0-9][0-9A-F]*)H|([0-9]+))"
                        r"|25([0-9A-F]{2})H)\s*$", re.I)
_SETINT_AH = re.compile(r"^AH\s*,\s*(?:dosSetInt|25H)\s*$", re.I)
_CONST_AL = re.compile(r"^AL\s*,\s*(?:([0-9][0-9A-F]*)H|([0-9]+))\s*$", re.I)
_INT_DOS = re.compile(r"^(?:DOS|21H)$", re.I)
_WRITES_AX = re.compile(r"^(?:AX|AH|AL)\b", re.I)
_WRITES_DX = re.compile(r"^(?:DX|DH|DL)\b", re.I)


def setvec_operands(rtl: Path) -> dict[str, list[tuple[int, str]]]:
    """{UPPER label: [(vector, "FILE.ASM:line"), ...]} for every `MOV DX,OFFSET <label>` of an
    assembled instruction (real-mode conditionals) in the *.ASM of the RTL tree but SE.ASM that
    is followed, before the next non-local label, by an INT DOS (or INT 21H) whose last AX
    load is `dosSetInt*256+N` or `25xxH` (or AH = dosSetInt with AL = a constant; numbers in
    MASM radix, decimal without an H), with DX not written in between (an XCHG with DX, CWD,
    MUL/IMUL/DIV/IDIV or a CALL also ends the search). The line is the MOV DX's. Any other instruction writing AX/AH/AL
    (or a CALL) between them leaves the vector unknown, and the operand is not listed."""
    out: dict[str, list[tuple[int, str]]] = {}
    for p in sorted(rtl.iterdir()):
        if p.suffix.upper() != ".ASM" or p.name.upper() == "SE.ASM":
            continue
        m = parse_asm(p.read_bytes().decode("latin-1"), p.stem.upper())
        ins = m.instrs
        for k, a in enumerate(ins):
            mo = _DX_OFFSET.match(a.operands) if a.mnemonic == "MOV" else None
            if mo is None or mo[1].startswith("@@"):
                continue
            vec = _setvec_after(ins, k)
            if vec is not None:
                out.setdefault(mo[1].upper(), []).append((vec, f"{p.name.upper()}:{a.line}"))
    return out


def _setvec_after(ins: list[SrcInstr], k: int) -> int | None:
    """The vector of the set-vector INT that consumes instruction k's DX, else None."""
    ah = al = ax = None
    for b in ins[k + 1:]:
        if any(not lab.startswith("@@") for lab in b.labels):
            return None
        if b.mnemonic == "INT":
            if not _INT_DOS.match(b.operands.strip()):
                return None
            if ax is not None:
                return ax
            if ah and al is not None:
                return al
            return None
        if b.mnemonic in ("CALL", "CWD", "MUL", "IMUL", "DIV", "IDIV"):
            return None     # a call, or DX:AX written implicitly
        ops = b.operands.strip()
        if b.mnemonic == "XCHG" and any(_WRITES_DX.match(o.strip()) for o in ops.split(",")):
            return None
        if _WRITES_DX.match(ops) and b.mnemonic not in ("CMP", "TEST", "PUSH", "OUT"):
            return None
        if _WRITES_AX.match(ops) and b.mnemonic not in ("CMP", "TEST", "PUSH", "OUT"):
            ax = None
            if b.mnemonic == "MOV" and (m := _SETINT_AX.match(ops)):
                ax = int(m[1], 16) if m[1] else int(m[2]) if m[2] else int(m[3], 16)
                ah, al = True, ax
            elif b.mnemonic == "MOV" and _SETINT_AH.match(ops):
                ah = True
            elif b.mnemonic == "MOV" and (m := _CONST_AL.match(ops)):
                al = int(m[1], 16) if m[1] else int(m[2])
            else:
                ah = al = None
    return None
