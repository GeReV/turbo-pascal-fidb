"""rtlalign: place the labels of an RTL `.ASM` module in compiled code by instruction alignment.

Why it exists: tp-fidb names RTL routines from Borland's source labels, but the map and the TPU
entry table only give addresses for public routines. Crt is linked whole and in source order,
so its private labels can be placed by aligning the module's instruction stream
(`rtlsrc.parse_asm`) against the disassembled code, cut into spans at labels whose offsets we
already know (anchors).

System is linked one module per TPU code block: `block_modules` matches blocks to modules by
the PUBLIC names of their named entries, and `system_placements` aligns each module to its
block with the named entries as anchors.

Method. `disasm` runs the host `ndisasm` (NASM) on the bytes; mnemonics go through
`rtlsrc.canon`, and a REP/REPE/REPNE prefix word is folded into the mnemonic as rtlsrc does.
`place` cuts the source and the code into spans at the anchors, disassembles each span from its
own anchor offset (so data bytes in one span cannot desynchronise the next), and aligns each
span alone with `difflib.SequenceMatcher(autojunk=False)` on mnemonics only.
Reading the code as the source spells it:
  - 8087 emulator form (`INT 34h..3Dh`) is decoded back to the 8087 instruction (`disasm`);
    `wait <fp op>` is the fp op, FNxxx is Fxxx, an operand-less FADD/FSUB/FMUL/FDIV(R) is
    its popping form (`fpkey`, `src_key`);
  - a bare segment prefix (`cs <string op>`) is one SEGxx instruction, as the source has it;
  - a skip-byte entry (rtlsrc's `DB` pseudo-instruction, then the instruction its opcode
    swallows) is one token, accepted only when the code proves it (`_skip_split`);
  - data of a known size between two source instructions (`AsmModule.data_before`) is cut
    out of the disassembly once the instruction before it is matched (`_align_span`).

Statuses (one `Placement` per label that is not `@@` local):
  clean     every source instruction from the label to the next label (a non-local label at a
            later instruction) is matched, consecutively, in one equal block;
  start     the label's own instruction is matched, the rest of its span is not all matched;
  boundary  (non-anchor labels) the label's instruction is matched, but unmatched code lies
            between the previous matched source instruction (or the span start) and it: the
            entry could be anywhere in `candidates` (offset None). Measured: the segment-
            register load at CRT.ASM:139 compiles to two instructions in 6.0/5.5, and the
            source MOV matched the second, 3 bytes after the real entry;
  unplaced  the label's own instruction is not matched (offset None);
  data      a data label (never placed, offset None);
  anchor    an anchor whose own instruction does not align: its offset is the anchor offset
            (the map's), not a measurement;
  entry     (System) a placed label on the offset of an UNNAMED TPU entry; `entry` = its index.
  quarantined (System) every row of a (slug, module) listed in align-quarantine.csv (a derivation input, not shipped),
            whose gate failure is a verified version difference (`apply_quarantine`); the
            status it would have is kept in `grade`. A quarantined row NEVER names anything:
            srcnames does not propose it.
An anchor is otherwise graded like any other label, so an anchor whose instruction aligns
somewhere else than its anchor offset is visible to the caller (`offset` != anchor offset).
Several labels on one instruction share its offset and span.
Call gate (`_call_gate`): every matched source CALL/JMP to a non-local label must hit that
label's placed offset (else `call_mismatch`); a direct target of an unplaced/boundary label that
lies where the label can be is kept in `call_target` as corroboration, never as a placement.
`prev_anchor`/`next_anchor` name the anchors that bound the label's span (the span's own
anchor for an anchor label); "" at the ends.
"""
import csv
import difflib
import io
import re
import shutil
import subprocess
from dataclasses import dataclass, field

from pathlib import Path

from . import rtlnames, tiers
from .names import NameRow, read_names
from .rtlsrc import AsmModule, canon, parse_asm
from .syspas import parse_externals
from .tpmap import LOAD_SEG, TpMap, parse_tpmap
from .tpu import SystemUnit

NDISASM_TIMEOUT = 60
_LINE = re.compile(r"^([0-9A-F]{8})\s+([0-9A-F]+)\s+(\S+)\s*(.*)$")
_REP = {"REP", "REPE", "REPZ", "REPNE", "REPNZ"}
_SEGPFX = {"CS", "DS", "ES", "SS"}


class AlignError(ValueError):
    pass


@dataclass(frozen=True)
class DisInstr:
    offset: int
    length: int
    mnemonic: str
    operands: str


@dataclass
class Placement:
    label: str
    line: int
    kind: str
    offset: int | None
    status: str
    equal: int
    total: int
    prev_anchor: str
    next_anchor: str
    block: int | None = None
    entry: int | None = None
    candidates: tuple[int, int] | None = None     # boundary: first..last possible entry offset
    call_target: list[int] = field(default_factory=list)    # corroborating direct targets
    call_mismatch: list[str] = field(default_factory=list)  # gate failures: "<target> from CRT:<line>"
    evidence: str = ""                            # per-routine differences (start/boundary)
    grade: str = ""                               # quarantined: the status it had
    quarantine: str = ""                          # quarantined: reason and covered failures
    module: str = ""                              # inserted module (`insert_placements`)


def disasm(code: bytes, org: int = 0) -> list[DisInstr]:
    """ndisasm's reading of `code`, one DisInstr per instruction, mnemonics canonical.
    Borland's 8087 EMULATOR form is read back as the 8087 instruction it stands for: TP/TASM
    object code keeps `WAIT; ESC x` as `INT 34h..3Bh` (ESC D8..DF) and a lone `FWAIT` as
    `INT 3Dh` (the linker patches them when no emulator is wanted). An `INT 34h..3Bh` at an
    instruction start is rewritten to `9B D8..DF` and the code decoded again, until none is
    left; `INT 3Dh` reads `WAIT`. `wait <fp op>` folds to the fp op (TASM emits the WAIT for
    the source instruction), and FNxxx reads Fxxx (`fpkey`), on both sides."""
    buf = bytearray(code)
    for _ in range(len(code) + 1):
        out = _disasm(bytes(buf), org)
        emu = [d.offset - org for d in out if d.mnemonic == "INT" and _EMU_INT.match(d.operands)]
        seg = [d.offset - org for d in out if d.mnemonic == "INT" and d.operands.lower() == "0x3c"
               and d.offset - org + 2 < len(buf) and buf[d.offset - org + 2] & 0x38 == 0x18]
        if not emu and not seg:
            return out
        for o in emu:
            buf[o + 1] = 0xD8 + buf[o + 1] - 0x34
            buf[o] = 0x9B
        for o in seg:
            # INT 3Ch, then the ESC byte with bits 7-6 = the override (00 DS, 01 SS, 10 CS,
            # 11 ES; measured: a CS-relative FLD of DF87.ASM:385 is stored with bits 10)
            x = buf[o + 2]
            buf[o:o + 3] = bytes([0x9B, (0x3E, 0x36, 0x2E, 0x26)[x >> 6], 0xD8 | (x & 7)])
    raise AlignError("emulator rewrite did not converge")


_EMU_INT = re.compile(r"^0x3[4-9ab]$", re.I)
_FP_POP = {"FADD", "FSUB", "FSUBR", "FMUL", "FDIV", "FDIVR"}


def src_key(mnemonic: str, operands: str) -> str:
    """Source mnemonic as the alignment compares it: `fpkey`, and an arithmetic FPU
    instruction without operands is its popping form (TASM assembles `FDIV` as FDIVP ST(1),ST)."""
    mnemonic = fpkey(mnemonic)
    if mnemonic in _FP_POP and not operands.strip():
        return mnemonic + "P"
    return mnemonic


def fpkey(mnemonic: str) -> str:
    """FNINIT -> FINIT etc.: the no-wait spelling differs only by the WAIT the alignment folds."""
    if mnemonic.startswith("FN") and mnemonic != "FNOP" and len(mnemonic) > 2:
        return "F" + mnemonic[2:]
    return mnemonic


def _disasm(code: bytes, org: int) -> list[DisInstr]:
    exe = shutil.which("ndisasm")
    if exe is None:
        raise AlignError("ndisasm (NASM) is not on PATH: it disassembles the code to align")
    if not code:
        return []
    try:
        r = subprocess.run([exe, "-b16", "-o", str(org), "-"], input=code, capture_output=True,
                           timeout=NDISASM_TIMEOUT, check=False)
    except subprocess.TimeoutExpired as e:
        raise AlignError(f"ndisasm timed out after {NDISASM_TIMEOUT}s") from e
    if r.returncode != 0:
        raise AlignError(f"ndisasm failed: {r.stderr.decode(errors='replace').strip()}")
    rows: list[tuple[int, str, str]] = []
    for ln in r.stdout.decode("latin-1").splitlines():
        m = _LINE.match(ln)
        if not m:
            continue   # a `-HEX` continuation line of a long instruction
        words = m[3].upper()
        rest = m[4].strip()
        if words in _REP and rest:
            nxt = rest.split(None, 1)
            mn = canon(words) + " " + canon(nxt[0])
            rest = nxt[1].strip() if len(nxt) > 1 else ""
        elif words == "WAIT" and rest and rest.upper().startswith("F"):
            nxt = rest.split(None, 1)
            mn = fpkey(canon(nxt[0]))
            rest = nxt[1].strip() if len(nxt) > 1 else ""
        elif words == "WAIT" and rest:
            # `wait mov ...`: an explicit WAIT before a non-FPU instruction is two instructions
            nxt = rest.split(None, 1)
            rows.append((int(m[1], 16), "WAIT", ""))
            rows.append((int(m[1], 16) + 1, fpkey(canon(nxt[0])), nxt[1].strip() if len(nxt) > 1 else ""))
            continue
        elif words == "INT" and rest.lower() == "0x3d":
            mn, rest = "WAIT", ""
        elif words in _SEGPFX and rest:
            # a bare override prefix before a string op: ndisasm prints `cs <op>`, the source
            # writes the prefix as a SEGxx pseudo-op with the string op as its operand (e.g.
            # MAIN.ASM:76): one instruction, mnemonic SEGxx
            mn = "SEG" + words
        else:
            mn = fpkey(canon(words))
        rows.append((int(m[1], 16), mn, rest))
    out: list[DisInstr] = []
    for i, (off, mn, ops) in enumerate(rows):
        nxt = rows[i + 1][0] if i + 1 < len(rows) else org + len(code)
        out.append(DisInstr(off, nxt - off, mn, ops))
    return out


def _instr_index(module: AsmModule) -> dict[str, int]:
    """Label (exact spelling) -> index of the instruction it labels."""
    at: dict[str, int] = {}
    for i, ins in enumerate(module.instrs):
        for name in ins.labels:
            at.setdefault(name, i)
    return at


def place(module: AsmModule, code: bytes, anchors: dict[str, int], start: int,
          end: int, entry_offsets: frozenset[int] | set[int] = frozenset(),
          data_failures: list[tuple[str, str]] | None = None) -> list[Placement]:
    """Place the module's labels in code[start:end] (see the module doc). Data in the code
    between two source instructions, of a size the directives give (`AsmModule.data_before`),
    is cut out of the disassembly once the instruction before it is matched (`_align_span`).
    Guards on that: literal data (`AsmModule.data_values`) must equal the code bytes, else the
    range is not cut and (span anchor, failure text) goes to `data_failures`; a label just
    after any cut data range stays placed only when an independent reference
    confirms its offset (a direct CALL/JMP/Jcc target in the code, or `entry_offsets`), else
    it is `boundary` (candidates: data start .. its match). And no label of a span is placed
    when unmatched code lies between the span's last match and the next anchor: each is
    `boundary` (candidates: its match .. the last unmatched instruction), unless that tail is
    one replaced terminal instruction (`_replaced_terminal`)."""
    data = {k: v for k, v in module.data_before.items() if v}
    labels = [lab for lab in module.labels if lab.kind != "local"]
    by_upper = {lab.name.upper(): lab for lab in labels}
    at = _instr_index(module)
    n = len(module.instrs)
    # anchors: validate and order
    cuts: list[tuple[int, int, str]] = []   # (instr index, offset, label)
    for name, off in anchors.items():
        lab = by_upper.get(name.upper())
        if lab is None or lab.kind == "data":
            raise AlignError(f"anchor {name} is not a code label of {module.module}")
        if lab.name not in at:
            raise AlignError(f"anchor {name} labels no instruction in {module.module}")
        if not start <= off < end:
            raise AlignError(f"anchor {name} at {off:#x} is outside [{start:#x}, {end:#x})")
        cuts.append((at[lab.name], off, lab.name))
    cuts.sort()
    for (i0, o0, a0), (i1, o1, a1) in zip(cuts, cuts[1:]):
        if i1 == i0:
            raise AlignError(f"anchors {a0} and {a1} label the same source instruction "
                             f"(CRT line {module.instrs[i0].line}): give one of them only")
        if o1 <= o0:
            raise AlignError(f"anchors out of source order: {a0} at {o0:#x} precedes {a1} at {o1:#x}")
    bounds = [(0, start, "")] + cuts + [(n, end, "")]
    # src index -> (dis instr, block id, index of the dis instr within its span)
    match: dict[int, tuple[DisInstr, int, int]] = {}
    span_of: list[tuple[str, str]] = [("", "")] * n
    span_lo: list[int] = [0] * n          # first source index of the instruction's span
    span_dis: list[list[DisInstr]] = []
    span_id: list[int] = [0] * n
    bid = 0
    unverified: dict[int, int] = {}       # src index -> start of the resynchronised data before it
    tail: dict[int, tuple[int, int]] = {}  # span -> unmatched code before the next anchor
    for sn, ((s0, c0, a0), (s1, c1, a1)) in enumerate(zip(bounds, bounds[1:])):
        for k in range(s0, s1):
            span_of[k] = (a0, a1)
            span_lo[k] = s0
            span_id[k] = sn
        # data before the span's first instruction only at the module start; data right before
        # the next anchor's instruction (k == s1) ends this span
        runs = {k: v for k, v in data.items() if s0 < k <= s1 or k == s0 == 0 and c0 == start}
        dis, sub, nb, unver, fails = _align_span(module, code, s0, s1, c0, c1, runs)
        unverified.update(unver)
        for k, lo, hi in fails:
            if data_failures is not None:
                data_failures.append((a0, f"data before {module.module}:{module.instrs[k].line} "
                                          f"at {lo:04x}-{hi:04x} differs from the source's literal values"))
        span_dis.append(dis)
        for k, (d, b, di) in sub.items():
            match[k] = (d, bid + b, di)
        bid += nb
        last = max((di for _, _, di in sub.values()), default=-1)
        rest = [x for x in dis[last + 1:] if x.mnemonic != DATA]
        src_rest = range(max(sub, default=s0 - 1) + 1, s1)
        if a1 and rest and not _replaced_terminal(module, src_rest, rest, dis):
            tail[sn] = (rest[0].offset, rest[-1].offset)
    anchor_off = {lab: off for _, off, lab in cuts}
    refs = set(entry_offsets)
    for dis in span_dis:
        for d in dis:
            if d.mnemonic in ("CALL", "JMP") or d.mnemonic.startswith(("J", "LOOP")):
                m = _DIRECT.match(d.operands.upper())
                if m:
                    refs.add(int(m[1], 16))
    starts = sorted({at[lab.name] for lab in labels if lab.name in at})
    out: list[Placement] = []
    for lab in labels:
        if lab.kind == "data":
            out.append(Placement(lab.name, lab.line, lab.kind, None, "data", 0, 0, "", ""))
            continue
        i = at.get(lab.name)
        if i is None:
            out.append(Placement(lab.name, lab.line, lab.kind, None, "unplaced", 0, 0, "", ""))
            continue
        j = next((s for s in starts if s > i), n)
        span = range(i, j)
        equal = sum(1 for k in span if k in match)
        prev_a, next_a = span_of[i]
        cands = None
        if i not in match:
            if lab.name in anchor_off:
                st, off = "anchor", anchor_off[lab.name]
            else:
                st, off = "unplaced", None
        else:
            d, _, di = match[i]
            off = d.offset
            blocks = {match[k][1] for k in span if k in match}
            st = "clean" if equal == len(span) and len(blocks) == 1 else "start"
            if lab.name not in anchor_off:
                # boundary gap: unmatched code between the previous matched source instruction
                # (or the span's start) and the label's own match makes the entry ambiguous
                p = next((k for k in range(i - 1, span_lo[i] - 1, -1) if k in match), None)
                prev_di = match[p][2] if p is not None else -1
                dis = span_dis[span_id[i]]
                # a resynchronised data range is not unmatched code
                gap = sum(1 for x in dis[prev_di + 1:di] if x.mnemonic != DATA)
                if gap:
                    cands = (next(x.offset for x in dis[prev_di + 1:di] if x.mnemonic != DATA),
                             d.offset)
                    st, off = "boundary", None
                elif i in unverified and off not in refs:
                    # right after a resynchronised data range: the declared size (and values)
                    # say nothing about bytes the source does not declare, so the offset is
                    # trusted only when something else points at it
                    cands = (unverified[i], d.offset)
                    st, off = "boundary", None
                if span_id[i] in tail:
                    # unmatched code between the span's last match and the next anchor: what
                    # the code holds there is unexplained, so no label of the span is trusted
                    cands = (cands[0] if cands else d.offset, tail[span_id[i]][1])
                    st, off = "boundary", None
        out.append(Placement(lab.name, lab.line, lab.kind, off, st, equal, len(span), prev_a, next_a,
                             candidates=cands))
    _call_gate(module, labels, match, out, start, end)
    return out


_SRC_TERMINAL = {"JMP", "RET", "RETF", "IRET"}
_CODE_TERMINAL = _SRC_TERMINAL | {"INT"}


def _replaced_terminal(module: AsmModule, src_rest: range, rest: list[DisInstr],
                       dis: list[DisInstr]) -> bool:
    """A span's unmatched tail is explained only when it is one source
    instruction against one code instruction, each the last of its side of the span, the
    source one a JMP/RET/RETF/IRET and the code one a control transfer (those or INT): the
    routine's last transfer was replaced, e.g. a jump by an INT."""
    return (len(src_rest) == 1 and len(rest) == 1 and rest[0] is dis[-1]
            and module.instrs[src_rest[0]].mnemonic in _SRC_TERMINAL
            and rest[0].mnemonic in _CODE_TERMINAL)


DATA = "(DATA)"   # pseudo-mnemonic of a resynchronised data range, on both sides


def _align_span(module: AsmModule, code: bytes, s0: int, s1: int, c0: int, c1: int,
                runs: dict[int, int]):
    """Align source instructions [s0, s1) with code [c0, c1). Returns (the code's instructions,
    {source index: (code instruction, local equal-block id, its index)}, block ids used).

    Data resynchronisation: `runs` = {k: n bytes of data just before source instruction k}.
    When instruction k-1 is matched (or k == s0, the span starting at the module start), the
    data is taken to occupy the n bytes after it: that range becomes one DATA pseudo
    instruction on both sides and the code after it is decoded from its end. Repeated until no
    run is newly fixed; a fixed run whose instruction k-1 no longer ends where the data starts
    is dropped and not tried again. A run with literal values (`AsmModule.data_values`) is
    fixed only when the code bytes equal them; otherwise it is refused and reported.
    Also returns ({k: data start} of every fixed run, [(k, lo, hi) refused on a value
    mismatch])."""
    failures: list[tuple[int, int, int]] = []
    fixed: dict[int, tuple[int, int]] = {}
    refused: set[int] = set()
    for _ in range(2 * len(runs) + 2):
        dis: list[DisInstr] = []
        pos = c0
        for k in sorted(fixed):
            lo, hi = fixed[k]
            dis += disasm(code[pos:lo], pos)
            dis.append(DisInstr(lo, hi - lo, DATA, ""))
            pos = hi
        dis += disasm(code[pos:c1], pos)
        toks = _tokens(module, s0, s1, set(fixed))
        sm = difflib.SequenceMatcher(None, [t[0] for t in toks], [d.mnemonic for d in dis],
                                     autojunk=False)
        sub: dict[int, tuple[DisInstr, int, int]] = {}
        nb = 0
        for blk in sm.get_matching_blocks():
            if blk.size == 0:
                continue
            nb += 1
            for t in range(blk.size):
                _, ks = toks[blk.a + t]
                d = dis[blk.b + t]
                if len(ks) == 1:
                    sub[ks[0]] = (d, nb, blk.b + t)
                elif len(ks) == 2:
                    pair = _skip_split(module, ks, d, code)
                    if pair is None:
                        nb += 1     # an unproven skip byte breaks the equal run
                        continue
                    sub[ks[0]] = (pair[0], nb, blk.b + t)
                    sub[ks[1]] = (pair[1], nb, blk.b + t)
        changed = False
        for k in list(fixed):
            lo = fixed[k][0]
            prev_end = c0 if k == s0 else (sub[k - 1][0].offset + sub[k - 1][0].length
                                           if k - 1 in sub else None)
            if prev_end != lo:
                del fixed[k]
                refused.add(k)
                changed = True
        for k, n in sorted(runs.items()):
            if k in fixed or k in refused:
                continue
            if k == s0:
                lo = c0
            elif k - 1 in sub:
                d = sub[k - 1][0]
                lo = d.offset + d.length
            else:
                continue
            hi = lo + n
            if hi > c1 or any(a < hi and lo < b for a, b in fixed.values()):
                refused.add(k)
                continue
            vals = module.data_values.get(k)
            if vals is not None and code[lo:hi] != vals:
                refused.add(k)
                failures.append((k, lo, hi))
                continue
            fixed[k] = (lo, hi)
            changed = True
        if not changed:
            return dis, sub, nb, {k: lo for k, (lo, _) in fixed.items()}, failures
    raise AlignError(f"{module.module}: data resynchronisation did not settle")


def _tokens(module: AsmModule, s0: int, s1: int,
            data_before: set[int] = frozenset()) -> list[tuple[str, tuple[int, ...]]]:
    """The span's source as alignment tokens (mnemonic, source indices). A skip-byte `DB`
    followed by an instruction in the span is ONE token: ndisasm decodes the opcode byte as an
    instruction that swallows the next one (`_skip_split` proves the reading on the code).
    A DATA token (no source index) precedes each instruction of `data_before`."""
    out: list[tuple[str, tuple[int, ...]]] = []
    k = s0
    while k < s1:
        if k in data_before:
            out.append((DATA, ()))
        ins = module.instrs[k]
        if ins.mnemonic == "DB" and k + 1 < s1:
            op = _skip_opcode(ins.operands)
            mn = _opcode_mnemonic(op) if op is not None else None
            if mn is not None:
                out.append((mn, (k, k + 1)))
                k += 2
                continue
        out.append((src_key(ins.mnemonic, ins.operands), (k,)))
        k += 1
    if s1 in data_before:
        out.append((DATA, ()))   # data that ends the span, before the next anchor
    return out


def _skip_opcode(operands: str) -> int | None:
    m = re.fullmatch(r"\s*(?:([0-9][0-9A-F]*)H|(\d+))\s*", operands, re.I)
    if m is None:
        return None
    v = int(m[1], 16) if m[1] else int(m[2])
    return v if v < 0x100 else None


_OPCODE_MN: dict[int, str | None] = {}


def _opcode_mnemonic(op: int) -> str | None:
    """What ndisasm prints for opcode byte `op` followed by zero operand bytes."""
    if op not in _OPCODE_MN:
        d = disasm(bytes([op]) + bytes(5))
        _OPCODE_MN[op] = d[0].mnemonic if d and d[0].mnemonic != "DB" else None
    return _OPCODE_MN[op]


def _skip_split(module: AsmModule, ks: tuple[int, ...], d: DisInstr,
                code: bytes) -> tuple[DisInstr, DisInstr] | None:
    """A merged skip-byte token matched code instruction `d`: the code proves the reading when
    d's first byte is the DB's opcode and the bytes after it decode as exactly one instruction
    with the swallowed source instruction's mnemonic. Returns the (DB, instruction) pair."""
    db, ins = module.instrs[ks[0]], module.instrs[ks[1]]
    if d.length < 2 or code[d.offset] != _skip_opcode(db.operands):
        return None
    rest = disasm(code[d.offset + 1:d.offset + d.length], d.offset + 1)
    if len(rest) != 1 or rest[0].mnemonic != src_key(ins.mnemonic, ins.operands):
        return None
    return DisInstr(d.offset, 1, "DB", db.operands), rest[0]


_DIRECT = re.compile(r"^(?:SHORT |NEAR |WORD )?0X([0-9A-F]+)$")


def _source_target(operands: str) -> str | None:
    toks = re.split(r"[\s,]+", operands.strip())
    return toks[-1].upper() if toks and toks[-1] else None


def _call_gate(module: AsmModule, labels, match, out: list[Placement], start: int,
               end: int) -> None:
    """Every matched source CALL/JMP to a non-local code label of the module must target that
    label's placed offset; a target of an unplaced/boundary label is recorded (`call_target`)
    when it lies where that label can be (its candidate range, or between the neighbouring
    placed labels), else it is a mismatch. Mismatches go to the target's `call_mismatch`."""
    by_upper = {p.label.upper(): p for p in out if p.kind != "data"}
    order = [p for p in out if p.kind != "data"]
    for k, (d, _, _) in sorted(match.items()):
        ins = module.instrs[k]
        if ins.mnemonic not in ("CALL", "JMP"):
            continue
        name = _source_target(ins.operands)
        p = by_upper.get(name) if name else None
        if p is None:
            continue
        m = _DIRECT.match(d.operands.upper())
        if m is None:
            continue
        tgt = int(m[1], 16)
        caller = f"{tgt:04x} from {module.module}:{ins.line}"
        if p.offset is not None and p.status != "boundary":
            if tgt != p.offset:
                p.call_mismatch.append(caller)
            continue
        if p.candidates is not None:
            lo, hi = p.candidates
        else:
            pos = order.index(p)
            lo = max((q.offset for q in order[:pos] if q.offset is not None), default=start)
            hi = min((q.offset for q in order[pos + 1:] if q.offset is not None), default=end)
        if lo <= tgt <= hi:
            if tgt not in p.call_target:
                p.call_target.append(tgt)
        else:
            p.call_mismatch.append(caller)


# --- Crt -----------------------------------------------------------------------------------

def crt_segment(exe: bytes, m: TpMap) -> tuple[int, bytes]:
    """The one CRT CODE segment of the map: (linear start, its bytes from the MZ image)."""
    segs = [s for s in m.segments if s.cls == "CODE" and s.name.upper() == "CRT"]
    if len(segs) != 1:
        raise AlignError(f"expected one CRT CODE segment in the map, found {len(segs)}")
    s = segs[0]
    if exe[:2] not in (b"MZ", b"ZM"):
        raise AlignError("not an MZ executable")
    hdr = int.from_bytes(exe[8:10], "little") * 16
    length = s.stop - s.start + 1 if s.length is None else s.length
    code = exe[hdr + s.start: hdr + s.start + length]
    if len(code) != length:
        raise AlignError(f"CRT segment {s.start:#x}+{length:#x} runs past the end of the EXE")
    return s.start, code


def _linear(address: str) -> int:
    seg, off = (int(x, 16) for x in address.split(":"))
    return (seg - LOAD_SEG) * 16 + off


def asm_start(m: TpMap, seg_start: int, code: bytes) -> int:
    """Offset of the first instruction after the far return that ends Crt's `@init`."""
    init = [r for r in m.rows if r.unit == "Crt" and r.name == "@init"]
    if len(init) != 1:
        raise AlignError(f"expected one Crt @init public in the map, found {len(init)}")
    off = _linear(init[0].address) - seg_start
    if not 0 <= off < len(code):
        raise AlignError(f"Crt @init at {init[0].address} is outside the CRT segment")
    for d in disasm(code[off:], off):
        if d.mnemonic == "RETF":
            return d.offset + d.length
    raise AlignError("no far return after Crt @init")


def _entry_guess(p: Placement) -> int | None:
    """Where a routine starts, for evidence only: the placed offset, else the first candidate,
    else a unique corroborating call target."""
    if p.offset is not None:
        return p.offset
    if p.candidates is not None:
        return p.candidates[0]
    if len(p.call_target) == 1:
        return p.call_target[0]
    return None


_SEGREGS = {"CS", "DS", "ES", "SS"}


def _ev_key(mnemonic: str, operands: str) -> str:
    """Evidence alignment key: the mnemonic, plus the destination when it is a segment
    register, so a split `MOV ES,x` (compiled as `MOV reg,x` + `MOV ES,reg`) pairs with the
    code's `MOV ES,...` and the helper MOV shows as the extra instruction."""
    dest = operands.split(",", 1)[0].strip().upper()
    mnemonic = fpkey(mnemonic)
    return f"{mnemonic} {dest}" if dest in _SEGREGS else mnemonic


def _lines(module: AsmModule, lo: int, hi: int) -> str:
    a, b = module.instrs[lo].line, module.instrs[hi - 1].line
    return f":{a}" if a == b else f":{a}-{b}"


def routine_evidence(module: AsmModule, code: bytes, placements: list[Placement],
                     label: str, end: int) -> str:
    """Differences between one routine's source (label .. next non-local label) and its code
    (the label's entry .. the next label's entry), aligned alone so that difflib cannot pull
    matches across routine boundaries. Mnemonics only. "" when the routine has no entry."""
    at = _instr_index(module)
    code_pl = [p for p in placements if p.kind != "data" and p.label in at]
    idx = next(k for k, p in enumerate(code_pl) if p.label == label)
    p = code_pl[idx]
    lo = _entry_guess(p)
    if lo is None:
        return ""
    i = at[label]
    later = [q for q in code_pl[idx + 1:] if at[q.label] > i]
    j = at[later[0].label] if later else len(module.instrs)
    hi = next((g for q in later if (g := _entry_guess(q)) is not None and g > lo), end)
    if not later or hi == end:
        bound = "end"
    elif _entry_guess(later[0]) == hi:
        bound = "next label"
    else:
        bound = "next placed label"
    dis = disasm(code[lo:hi], lo)
    src = module.instrs[i:j]
    sm = difflib.SequenceMatcher(None, [_ev_key(src_key(x.mnemonic, x.operands), x.operands) for x in src],
                                 [_ev_key(d.mnemonic, d.operands) for d in dis], autojunk=False)
    parts = []
    for tag, a1, a2, b1, b2 in sm.get_opcodes():
        if tag == "equal":
            continue
        # code of the same mnemonic as the matched source instruction just after (just before)
        # the difference is read as that instruction compiled to several (e.g. `MOV ES,x` via
        # a register), or as extra code after it
        # (one instruction at most on each side: the reading is a guess for the reviewer)
        tail = b2
        if a2 < len(src) and dis[b2 - 1].mnemonic == src[a2].mnemonic:
            tail -= 1
        head_ = b1
        if head_ < tail and a1 > 0 and dis[b1].mnemonic == src[a1 - 1].mnemonic:
            head_ += 1
        if head_ > b1:
            parts.append(f"after :{src[a1 - 1].line} extra "
                         + " ".join(d.mnemonic for d in dis[b1:head_]))
        cm = " ".join(d.mnemonic for d in dis[head_:tail])
        sm_ = " ".join(x.mnemonic for x in src[a1:a2])
        if a2 > a1 and cm:
            parts.append(f"{_lines(module, i + a1, i + a2)} {sm_} -> {cm}")
        elif a2 > a1:
            parts.append(f"{_lines(module, i + a1, i + a2)} {sm_} missing")
        elif cm:
            where = f"after :{src[a1 - 1].line}" if a1 else f"before :{src[0].line}"
            parts.append(f"{where} extra {cm}")
        if tail < b2:
            mn = src[a2].mnemonic
            parts.append(f":{src[a2].line} {mn} -> "
                         + " ".join(d.mnemonic for d in dis[tail:b2]) + f" {mn} (split)")
    head = f"code {lo:04x}-{hi:04x} ({bound})"
    return "; ".join([head] + parts) if parts else head + "; no difference"


@dataclass
class CrtAlignment:
    seg_start: int
    asm_start: int
    anchors: dict[str, int]          # UPPER label -> Crt offset (the map publics)
    anchor_names: dict[str, int]     # source spelling -> Crt offset
    placements: list[Placement]
    agreement: tuple[int, int]       # map publics placed at their map offset by an UNANCHORED run
    disagree: list[str]              # map publics that land elsewhere (either run)
    gate: list[str] = field(default_factory=list)   # call-gate failures (either run)
    free_boundary: list[str] = field(default_factory=list)  # publics boundary in the free run,
    # their map offset inside the candidate range


def crt_anchors(rows: list[NameRow], seg_start: int, seg_len: int) -> dict[str, int]:
    """Crt rows of a names CSV (map publics but @init) -> {UPPER name: offset in CRT}."""
    out: dict[str, int] = {}
    for r in rows:
        if r.unit != "Crt" or r.name == "@init":
            continue
        off = _linear(r.address) - seg_start
        if not 0 <= off < seg_len:
            raise AlignError(f"Crt row {r.name} at {r.address} is outside the CRT segment")
        if r.name.upper() in out:
            raise AlignError(f"Crt row {r.name} appears twice")
        out[r.name.upper()] = off
    return out


def align_crt(exe: bytes, map_text: str, names: list[NameRow], crt_asm: str, *,
              tpmap_made: bool = False) -> CrtAlignment:
    """`tpmap_made`: TPMAP.EXE made the map (TP 4.0; tpmap.parse_tpmap)."""
    m = parse_tpmap(map_text, tpmap_made=tpmap_made)
    seg_start, code = crt_segment(exe, m)
    a0 = asm_start(m, seg_start, code)
    module = parse_asm(crt_asm, "CRT")
    anchors = crt_anchors(names, seg_start, len(code))
    pl = place(module, code, anchors, a0, len(code))
    free_pl = place(module, code, {}, a0, len(code))
    free = {p.label.upper(): p for p in free_pl}
    spell = {p.label.upper(): p.label for p in pl}
    anchor_names = {spell.get(k, k): v for k, v in anchors.items()}
    agree = sum(1 for k, v in anchors.items() if free[k].offset == v)
    fb = sorted(spell[k] for k, v in anchors.items()
                if free[k].candidates is not None and free[k].candidates[0] <= v <= free[k].candidates[1])
    off_free = {spell[k] for k, v in anchors.items()
                if (free[k].offset not in (None, v))
                or (free[k].candidates is not None and spell[k] not in fb)}
    off_anch = {p.label for p in pl if p.label.upper() in anchors
                and p.offset != anchors[p.label.upper()]}
    gate = [f"{run} {p.label}: {c}" for run, ps in (("anchored", pl), ("unanchored", free_pl))
            for p in ps for c in p.call_mismatch]
    for p in pl:
        if p.status in ("start", "boundary") or (p.status == "unplaced" and p.call_target):
            p.evidence = routine_evidence(module, code, pl, p.label, len(code))
    return CrtAlignment(seg_start, a0, anchors, anchor_names, pl, (agree, len(anchors)),
                        sorted(off_free | off_anch), gate, fb)


CSV_HEADER = ["unit", "block", "label", "kind", "line", "offset", "full_link", "status", "equal",
              "total", "prev_anchor", "next_anchor", "candidates", "call_target", "call_mismatch",
              "evidence"]


def crt_csv(placements: list[Placement]) -> str:
    f = io.StringIO()
    w = csv.writer(f, lineterminator="\n")
    w.writerow(CSV_HEADER)
    for p in placements:
        off = "" if p.offset is None else f"{p.offset:04x}"
        cand = "" if p.candidates is None else f"{p.candidates[0]:04x}-{p.candidates[1]:04x}"
        w.writerow(["Crt", "", p.label, p.kind, p.line, off, f"0000:{off}" if off else "", p.status,
                    p.equal, p.total, p.prev_anchor, p.next_anchor, cand,
                    " ".join(f"{t:04x}" for t in p.call_target), "; ".join(p.call_mismatch),
                    p.evidence])
    return f.getvalue()


# --- System --------------------------------------------------------------------------------
#
# System is linked one `.ASM` module per TPU code block. A block is matched to a module by the
# PUBLIC names of its named entries (`block_modules`), then the module's labels are placed in
# the block with the named entries as anchors (`system_placements`). Offsets are block offsets;
# the CSV's full_link column adds the block's start in the full-link layout
# (tiers.full_link_addresses).

def _find(d: Path, name: str) -> Path | None:
    return next((p for p in d.iterdir() if p.name.upper() == name.upper()), None)


def named_entries(slug: str, unit: SystemUnit, rtl: Path, names_csv: Path | None,
                  hand7x: Path | None) -> dict[int, str]:
    """{entry index: name} of the System entries already named. 7.x (names_csv None): the
    k-th MSDOS external of the RTL's SYSTEM.PAS, plus that version's reviewed rows of
    hand7x (data/inputs/hand-names-7x.csv). 5.5/6.0: the System rows of data/reports/names-<slug>.csv,
    each naming every entry at its full-link address (an address with no entry raises)."""
    if names_csv is not None:
        by_addr: dict[str, list[int]] = {}
        for k, a in tiers.full_link_addresses(unit).items():
            by_addr.setdefault(a, []).append(k)
        out: dict[int, str] = {}
        for r in read_names(names_csv):
            if r.unit != tiers.SYSTEM:
                continue
            if r.address not in by_addr:
                raise AlignError(f"{names_csv}: {r.name} at {r.address} is no entry's full-link address")
            for k in by_addr[r.address]:
                out[k] = r.name
        return out
    if hand7x is None or slug not in rtlnames.VERSIONS:
        raise AlignError(f"slug {slug}: give a names CSV, or (7.x) the hand-names-7x CSV")
    pas = _find(rtl, "SYSTEM.PAS")
    if pas is None:
        raise AlignError(f"no SYSTEM.PAS in {rtl}")
    out = {e.index: e.name for e in parse_externals(pas.read_bytes().decode("latin-1"), {"MSDOS"})}
    for k, n in rtlnames.reviewed(rtlnames.read_rows(hand7x), slug).items():
        if k in out:
            raise AlignError(f"hand-names row {slug},{k} ({n}) repeats external {out[k]}")
        out[k] = n
    return out


def _module_publics(rtl: Path, mod: str) -> tuple[str, set[str]]:
    """("ASM" | "OBJ" | "", UPPER public names) of a linked module."""
    asm = _find(rtl, f"{mod}.ASM")
    if asm is not None:
        return "ASM", {x.upper() for x in rtlnames.asm_publics(asm.read_bytes().decode("latin-1"))}
    obj = _find(rtl, f"{mod}.OBJ")
    if obj is not None:
        return "OBJ", {x.upper() for x in rtlnames.omf_publics(obj.read_bytes())}
    return "", set()


def block_modules(unit: SystemUnit, named: dict[int, str], rtl: Path,
                  linked: list[str], content: bool = False,
                  content_evidence: dict[int, str] | None = None
                  ) -> tuple[dict[int, str], dict[int, str]]:
    """(block -> module, block -> reason unmapped). A block maps to the one linked module whose
    PUBLIC list (ASM; PUBDEFs for an OBJ-only module) holds the most of its named entries'
    names, and only if every one of them is PUBLIC there. Unmapped: `no named entry`,
    `names in several modules: ...` (or in none), `OBJ only: <MOD>` (no source to align).
    When the TPU has one block per linked module (7.x), block b must be module b: a mapped
    block elsewhere, or an OBJ-only block of another module, raises.
    content (opt-in, used for TP 5.0): then a `no named entry` block is mapped by its code when
    `content_fits` gives it exactly one module (see there); `content_evidence` (when given)
    gets block -> the fit's description."""
    mods, why = _block_modules_by_name(unit, named, rtl, linked)
    if content:
        for b, (mod, ev) in content_modules(unit, mods, why, rtl, linked).items():
            mods[b] = mod
            del why[b]
            if content_evidence is not None:
                content_evidence[b] = ev
    return mods, why


# A content-mapped block needs at least this many distinct entry offsets: a one-entry block
# at offset 0 fits any module whose first label is PUBLIC (measured: 4-5 such blocks per
# version fit several modules), so it is never mapped by content.
CONTENT_MIN_ENTRIES = 2


def content_fits(unit: SystemUnit, b: int, rtl: Path, modules: list[str]) -> list[tuple[str, list[str]]]:
    """The ASM modules of `modules` whose code fits block b: the module placed over the whole
    block without anchors (`place`), every distinct entry offset of the block is the placed
    offset (status clean or start) of a PUBLIC label of the module. [(module, the label at
    each entry offset, in offset order)]."""
    code = unit.blocks[b].code
    offs = sorted({e.offset for e in unit.entries if e.block == b})
    out = []
    for m in modules:
        kind, pubs = _module_publics(rtl, m)
        if kind != "ASM":
            continue
        asm = _find(rtl, f"{m}.ASM")
        module = parse_asm(asm.read_bytes().decode("latin-1"), m)
        try:
            pl = place(module, code, {}, 0, len(code), set(offs), [])
        except AlignError:
            continue
        at: dict[int, str] = {}
        for p in pl:
            if p.status in ("clean", "start") and p.offset is not None and p.label.upper() in pubs:
                at.setdefault(p.offset, p.label)
        if offs and all(o in at for o in offs):
            out.append((m, [at[o] for o in offs]))
    return out


def content_modules(unit: SystemUnit, mods: dict[int, str], why: dict[int, str], rtl: Path,
                    linked: list[str]) -> dict[int, tuple[str, str]]:
    """Blocks to map by content: each `no named entry` block with at least
    CONTENT_MIN_ENTRIES distinct entry offsets whose `content_fits` over ALL linked modules is
    exactly one module, and that module is mapped to no other block (free); a module that two
    blocks fit maps neither. The fit must be unique among all modules, not among the free ones:
    restricted to the free modules, a block whose own module is taken can be left with one
    wrong fit (5.0/5.5 block 21, TSTR, then fits TCHR alone). Measured on the production path
    (`block_modules(..., content=True)` with each name-mapped block's names hidden in turn;
    tests/test_rtlalign.py): no block of 5.0, 5.5 or either 6.0 release is mapped to another
    module than its own. {block: (module, evidence)}."""
    taken = set(mods.values())
    got: dict[int, tuple[str, str]] = {}
    for b in sorted(why):
        if why[b] != "no named entry":
            continue
        offs = sorted({e.offset for e in unit.entries if e.block == b})
        if len(offs) < CONTENT_MIN_ENTRIES:
            continue
        fits = content_fits(unit, b, rtl, linked)
        if len(fits) == 1 and fits[0][0] not in taken:
            m, labels = fits[0]
            got[b] = (m, "content fit: " + ", ".join(
                f"{o:04x} {lab}" for o, lab in zip(offs, labels)))
    claimed: dict[str, list[int]] = {}
    for b, (m, _) in got.items():
        claimed.setdefault(m, []).append(b)
    return {b: v for b, v in got.items() if len(claimed[v[0]]) == 1}


def _block_modules_by_name(unit: SystemUnit, named: dict[int, str], rtl: Path,
                           linked: list[str]) -> tuple[dict[int, str], dict[int, str]]:
    pubs = {m: _module_publics(rtl, m) for m in linked}
    mods: dict[int, str] = {}
    why: dict[int, str] = {}
    for b in range(len(unit.blocks)):
        ns = {named[e.index].upper() for e in unit.entries if e.block == b and e.index in named}
        if not ns:
            why[b] = "no named entry"
            continue
        hits = {m: len(ns & pubs[m][1]) for m in linked}
        top = max(hits.values())
        best = [m for m in linked if hits[m] == top]
        if top == 0 or len(best) > 1 or top != len(ns):
            where = sorted(m for m in linked if hits[m])
            missing = sorted(n for n in ns if not any(n in pubs[m][1] for m in linked))
            if missing:
                why[b] = "missing from every module: " + ", ".join(missing)
            else:
                why[b] = "names in several modules: " + ", ".join(where)
        elif pubs[best[0]][0] == "OBJ":
            why[b] = f"OBJ only: {best[0]}"
        else:
            mods[b] = best[0]
    if len(linked) == len(unit.blocks):
        for b in range(len(unit.blocks)):
            got = mods.get(b) or (why[b][len("OBJ only: "):] if why[b].startswith("OBJ only: ") else None)
            if got != linked[b]:
                raise AlignError(f"block {b} maps to {got or why[b]!r}, but link position {b + 1} "
                                 f"is {linked[b]}")
    return mods, why


def block_starts(unit: SystemUnit) -> list[int]:
    """Each block's start in the full-link layout (blocks back to back, tiers.full_link_addresses)."""
    starts, pos = [], 0
    for blk in unit.blocks:
        starts.append(pos)
        pos += blk.size
    return starts


def system_placements(unit: SystemUnit, named: dict[int, str], modules: dict[int, str],
                      rtl: Path, gate: list[str] | None = None) -> list[Placement]:
    """Place every mapped block's module labels in the block. Anchors are the block's named
    entries whose name is a label of the module (several on one source instruction: the
    lowest entry index). A label equal to a named entry's name is never a row. A placed
    label on the offset of an UNNAMED entry of the block gets status `entry` (lowest index of
    that offset in `entry`). Gate: call-gate failures, and an anchor that lands elsewhere than
    its entry offset or whose own instruction does not align at all (every entry difference
    is a failure), and literal data that differs from the code. Appended to `gate` when given,
    as `anchor: block <b> <MOD>: <anchor> ...`, `call gate: block <b> <MOD> <label>: ...` and
    `data: block <b> <MOD> span <anchor>: ...` (`apply_quarantine` parses these)."""
    named_upper = {n.upper() for n in named.values()}
    out: list[Placement] = []
    if gate is None:
        gate = []
    for b in sorted(modules):
        mod = modules[b]
        asm = _find(rtl, f"{mod}.ASM")
        if asm is None:
            raise AlignError(f"block {b}: no {mod}.ASM in {rtl}")
        module = parse_asm(asm.read_bytes().decode("latin-1"), mod)
        code = unit.blocks[b].code
        at = _instr_index(module)
        by_upper = {lab.name.upper(): lab for lab in module.labels
                    if lab.kind not in ("local", "data")}
        es = sorted((e for e in unit.entries if e.block == b), key=lambda e: e.index)
        anchors: dict[str, int] = {}
        taken: set[int] = set()
        for e in es:
            lab = by_upper.get(named[e.index].upper()) if e.index in named else None
            if lab is None or lab.name not in at or at[lab.name] in taken or lab.name in anchors:
                continue
            taken.add(at[lab.name])
            anchors[lab.name] = e.offset
        dfail: list[tuple[str, str]] = []
        pl = place(module, code, anchors, 0, len(code), {e.offset for e in es}, dfail)
        gate += [f"data: block {b} {mod} span {a}: {t}" for a, t in dfail]
        unnamed: dict[int, int] = {}
        for e in es:
            if e.index not in named:
                unnamed.setdefault(e.offset, e.index)
        for p in pl:
            p.block = b
            if p.label in anchors:
                if p.status == "anchor":
                    gate.append(f"anchor: block {b} {mod}: {p.label} at {anchors[p.label]:04x} "
                                f"has no aligned instruction")
                elif p.offset != anchors[p.label]:
                    gate.append(f"anchor: block {b} {mod}: {p.label} at {anchors[p.label]:04x} "
                                f"aligns at {'none' if p.offset is None else format(p.offset, '04x')}")
                continue
            gate += [f"call gate: block {b} {mod} {p.label}: {c}" for c in p.call_mismatch]
            if p.label.upper() in named_upper:
                continue
            if p.status in ("start", "boundary") or (p.status == "unplaced" and p.call_target):
                p.evidence = routine_evidence(module, code, pl, p.label, len(code))
            if p.offset is not None and p.status in ("clean", "start") and p.offset in unnamed:
                if p.status == "start":
                    p.evidence = routine_evidence(module, code, pl, p.label, len(code))
                p.entry = unnamed[p.offset]
                p.status = "entry"
            out.append(p)
    return out


QUARANTINE_HEADER = ["slug", "module", "anchor", "reason"]
_GATE_ANCHOR = re.compile(r"^anchor: block (\d+) (\w+): (\S+) ")
_GATE_CALL = re.compile(r"^call gate: block (\d+) (\w+) (\S+): ")
_GATE_DATA = re.compile(r"^data: block (\d+) (\w+) span (\S*): ")


def read_quarantine(path) -> dict[tuple[str, str, str], str]:
    """align-quarantine.csv (a derivation input, not shipped): {(slug, MODULE, ANCHOR or ""): reason}. An empty anchor
    quarantines the whole module; an anchor, only the rows of its span (from it to the next
    anchor). Raises on a bad header, an empty slug/module/reason, or a key listed twice."""
    with open(path, newline="") as f:
        r = csv.reader(f)
        if next(r, None) != QUARANTINE_HEADER:
            raise AlignError(f"{path}: header is not {','.join(QUARANTINE_HEADER)}")
        out: dict[tuple[str, str, str], str] = {}
        for n, row in enumerate(r, 2):
            if len(row) != 4 or not all(row[i].strip() for i in (0, 1, 3)):
                raise AlignError(f"{path}:{n}: expected slug,module,anchor,reason")
            key = (row[0].strip(), row[1].strip().upper(), row[2].strip().upper())
            if key in out:
                raise AlignError(f"{path}:{n}: {' '.join(key)} listed twice")
            out[key] = row[3].strip()
        return out


def apply_quarantine(slug: str, placements: list[Placement], modules: dict[int, str],
                     gate: list[str], quarantine: dict[tuple[str, str, str], str]
                     ) -> tuple[list[str], list[str]]:
    """Quarantine `slug`'s listed (module, anchor) keys that cover a gate failure: every row of
    the module (anchor "") or of the anchor's span (rows whose prev_anchor is it) gets status
    `quarantined`, the former status in `grade`, the reason and the covered failures in
    `quarantine`. A failure's span: the anchor itself (`anchor:`), the target label's
    prev_anchor (`call gate:`), the named span (`data:`); a module key covers every span.
    Returns (uncovered gate failures, stale keys: listed for this slug, covering nothing).
    A caller must fail on either list being non-empty."""
    mine = {(m, a): r for (s, m, a), r in quarantine.items() if s == slug}
    by_label = {(p.block, p.label): p for p in placements}
    used: dict[tuple[str, str], list[str]] = {}
    uncovered = []
    for g in gate:
        ma, mc, md = _GATE_ANCHOR.match(g), _GATE_CALL.match(g), _GATE_DATA.match(g)
        if ma:
            b, mod, span = int(ma[1]), ma[2], ma[3]
        elif mc:
            b, mod = int(mc[1]), mc[2]
            tgt = by_label.get((b, mc[3]))
            span = tgt.prev_anchor if tgt is not None else ""
        elif md:
            b, mod, span = int(md[1]), md[2], md[3]
        else:
            raise AlignError(f"gate message of no known form: {g!r}")
        for key in ((mod.upper(), ""), (mod.upper(), span.upper())):
            if key in mine:
                used.setdefault(key, []).append(g)
                break
        else:
            uncovered.append(g)
    stale = [f"{slug},{m},{a}: covers no gate failure" for (m, a) in sorted(mine) if (m, a) not in used]
    for p in placements:
        mod = modules.get(p.block) if p.block is not None else None
        if mod is None:
            continue
        for key in ((mod.upper(), ""), (mod.upper(), p.prev_anchor.upper())):
            if key in used:
                p.grade, p.status = p.status, "quarantined"
                p.quarantine = "; ".join([mine[key]] + used[key])
                break
    return uncovered, stale


SYSTEM_CSV_HEADER = CSV_HEADER + ["grade", "quarantine"]


def system_csv(placements: list[Placement], block_start: list[int]) -> str:
    f = io.StringIO()
    w = csv.writer(f, lineterminator="\n")
    w.writerow(SYSTEM_CSV_HEADER)
    for p in placements:
        if p.block is None:
            raise AlignError(f"System placement {p.label} has no block")
        off = "" if p.offset is None else f"{p.offset:04x}"
        full = "" if p.offset is None else f"0000:{block_start[p.block] + p.offset:04x}"
        cand = "" if p.candidates is None else f"{p.candidates[0]:04x}-{p.candidates[1]:04x}"
        kind = f"entry:{p.entry}" if p.entry is not None else p.kind
        w.writerow(["System", p.block, p.label, kind, p.line, off, full, p.status, p.equal,
                    p.total, p.prev_anchor, p.next_anchor, cand,
                    " ".join(f"{t:04x}" for t in p.call_target), "; ".join(p.call_mismatch),
                    p.evidence, p.grade, p.quarantine])
    return f.getvalue()


# --- modules linked inside another module's block ----------------------------------------
#
# A version's TPU may hold a module's code inside another module's block: 5.5 and 6.0 have no
# TFIO block, and the code of 7.x's TFIO.ASM (FileOpen, FileAppend) sits in the TCTL block
# between DoFunction and FileRead. align-inserts.csv (a derivation input, not shipped) lists each such case (INSERT_HEADER:
# slug, into = the block's module, module = the inserted one, start = the block offset where
# the inserted code begins, before = the into-module label that follows it, reason); the
# inserted module is aligned alone in [start, placed offset of `before`) with no anchors, as
# `place` aligns any span, and its rows carry their own module.

INSERT_HEADER = ["slug", "into", "module", "start", "before", "reason"]


@dataclass(frozen=True)
class Insert:
    slug: str
    into: str
    module: str
    start: int
    before: str
    reason: str


def read_inserts(path) -> list[Insert]:
    """align-inserts.csv (a derivation input, not shipped). Raises on a bad header, an empty field, a start that is not
    hex, or a (slug, module) listed twice."""
    with open(path, newline="") as f:
        r = csv.reader(f)
        if next(r, None) != INSERT_HEADER:
            raise AlignError(f"{path}: header is not {','.join(INSERT_HEADER)}")
        out: list[Insert] = []
        seen: set[tuple[str, str]] = set()
        for n, row in enumerate(r, 2):
            if len(row) != len(INSERT_HEADER) or not all(x.strip() for x in row):
                raise AlignError(f"{path}:{n}: expected {','.join(INSERT_HEADER)}")
            if not re.fullmatch(r"[0-9a-fA-F]{1,4}", row[3].strip()):
                raise AlignError(f"{path}:{n}: start {row[3]!r} is not a hex offset")
            key = (row[0].strip(), row[2].strip().upper())
            if key in seen:
                raise AlignError(f"{path}:{n}: {key[0]} {key[1]} listed twice")
            seen.add(key)
            out.append(Insert(row[0].strip(), row[1].strip().upper(), row[2].strip().upper(),
                              int(row[3], 16), row[4].strip(), row[5].strip()))
        return out


def insert_placements(unit: SystemUnit, modules: dict[int, str], placements: list[Placement],
                      ins: Insert, rtl: Path, gate: list[str] | None = None
                      ) -> tuple[int, int, list[Placement]]:
    """(block, end, placements) of `ins.module`'s labels in the block that `ins.into` maps to,
    over [ins.start, end), end = the placed offset of the into-module label `ins.before`.
    Refused (AlignError): `into` maps to no block or to several, `before` is not placed
    (clean, start or entry) in that block, start >= end, the code before `start` does not
    end in a near return (the into-module's last routine before the insert must end there), or
    `start` is neither a direct near CALL target nor a stored far-pointer offset in the block
    (tpnames.near_call_targets / stored_far_targets on the block's own bytes: a CS segment
    half; own_para -1, so no relocated SEG counts), so a hand-typed start must be a real entry.
    Rows get block, module and, for start/boundary rows, routine evidence; a call-gate
    failure is appended to `gate` as `call gate: block <b> <MODULE> <label>: ...`."""
    if gate is None:
        gate = []
    blocks = [b for b, m in modules.items() if m.upper() == ins.into]
    if len(blocks) != 1:
        raise AlignError(f"insert {ins.module}: {ins.into} maps to {len(blocks)} blocks")
    b = blocks[0]
    code = unit.blocks[b].code
    bp = [p for p in placements if p.block == b and p.label == ins.before
          and p.status in ("clean", "start", "entry") and p.offset is not None]
    if len(bp) != 1:
        raise AlignError(f"insert {ins.module}: {ins.before} is not placed in block {b}")
    end = bp[0].offset
    s0 = ins.start
    if not 0 < s0 < end:
        raise AlignError(f"insert {ins.module}: start {s0:04x} is not before {ins.before} at {end:04x}")
    if not (code[s0 - 1] == 0xC3 or (s0 >= 3 and code[s0 - 3] == 0xC2)):
        raise AlignError(f"insert {ins.module}: the code before {s0:04x} does not end in a near return")
    from .tpnames import near_call_targets, stored_far_targets
    cuts = sorted({e.offset for e in unit.entries if e.block == b}
                  | {p.offset for p in placements if p.block == b and p.offset is not None})
    if s0 not in near_call_targets(code, cuts) | stored_far_targets(code, cuts, -1):
        raise AlignError(f"insert {ins.module}: start {s0:04x} is neither a near call target nor "
                         f"a stored far-pointer offset in block {b}")
    asm = _find(rtl, f"{ins.module}.ASM")
    if asm is None:
        raise AlignError(f"insert: no {ins.module}.ASM in {rtl}")
    module = parse_asm(asm.read_bytes().decode("latin-1"), ins.module)
    es = {e.offset for e in unit.entries if e.block == b}
    dfail: list[tuple[str, str]] = []
    pl = place(module, code, {}, s0, end, es, dfail)
    gate += [f"data: block {b} {ins.module} span {a}: {t}" for a, t in dfail]
    for p in pl:
        p.block, p.module = b, ins.module
        gate += [f"call gate: block {b} {ins.module} {p.label}: {c}" for c in p.call_mismatch]
        if p.status in ("start", "boundary") or (p.status == "unplaced" and p.call_target):
            p.evidence = routine_evidence(module, code, pl, p.label, end)
    return b, end, pl


def insert_csv(placements: list[Placement], block_start: list[int]) -> str:
    """`system_csv` plus a last column `module` (srcnames.read_align reads a row's module from
    it instead of from its block)."""
    rows = list(csv.reader(io.StringIO(system_csv(placements, block_start))))
    f = io.StringIO()
    w = csv.writer(f, lineterminator="\n")
    w.writerow(rows[0] + ["module"])
    for row, p in zip(rows[1:], placements):
        w.writerow(row + [p.module])
    return f.getvalue()
