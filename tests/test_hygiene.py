"""Evidence hygiene: no instruction transcripts in committed evidence.

Borland material is never committed, and that includes disassembly: a mnemonic
together with its operands ("a transcript") must not appear in evidence cells,
reports or notes. Describe the comparison in prose instead (same reserve
constant, same comparison, same exit path), or cite `FILE:line`.

Scope (controller ruling R1): `inputs/`, `reports/`, `notes/` and `README.md`.
Deliberately NOT scanned:
  * `tests/`: synthetic ASM written for tests is allowed (it is ours, not
    Borland's), so scanning it would only produce false positives.
  * `docs/superpowers/`: designs and plans that describe our own tooling
    (e.g. which interrupts a probe hooks).
This test does not cover git history; the history is cleaned by squash merging.

ALLOWLIST: an entry is allowed only for a hit that names a SINGLE instruction
as a description of tooling or behaviour. A run of two or more operand-bearing
instructions is never allowlisted. Every entry carries a reason.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

SCAN_GLOBS = [
    "inputs/**/*.csv",
    "reports/**/*.csv",
    "reports/**/*.md",
    "notes/**/*.md",
    "README.md",
]

MNEMONICS = (
    "mov|movs[bwd]?|movzx|movsx|lea|push|pop|pusha|popa|add|adc|sub|sbb|cmp|test|"
    "and|or|xor|not|neg|inc|dec|mul|imul|div|idiv|shl|shr|sar|sal|rol|ror|rcl|rcr|"
    "jmp|call|ret|retf|jz|jnz|je|jne|ja|jae|jb|jbe|jg|jge|jl|jle|jc|jnc|jo|jno|js|jns|"
    "jcxz|loop|loope|loopne|xchg|les|lds|lodsb|lodsw|stosb|stosw|scasb|scasw|"
    "cmpsb|cmpsw|int|in|out|sti|cli|cld|std|cbw|cwd|sahf|lahf|"
    # x87 (8087) mnemonics. A bare one with no operand ("FRNDINT") is not a hit:
    # bare-mnemonic runs are the user's pending citation question (ruling R1).
    "fld1|fldz|fldcw|fld|fstcw|fnstcw|fstsw|fnstsw|fstp|fst|fild|fistp|fist|"
    "faddp|fadd|fsubrp|fsubr|fsubp|fsub|fmulp|fmul|fdivrp|fdivr|fdivp|fdiv|"
    "fcompp|fcomp|fcom|fxch|fscale|frndint|fabs|fchs|fsqrt|fprem|fwait|"
    "fninit|finit|fxam|ftst"
)
# General registers, segment registers and the x87 stack registers
# (ST, ST0-ST7, ST(0)-ST(7)).
REG = (
    r"(?:[abcd][xlh]|[sd]i|[sb]p|[cdesf]s|e[abcd]x|e[sd]i|e[sb]p"
    r"|st(?:\([0-7]\)|[0-7])?)"
)
IMM = r"(?:0x[0-9a-f]+|[0-9][0-9a-f]*h|\d+)"
MEM = (
    r"(?:(?:byte|word|dword|qword|tbyte|tword)\s+)?(?:ptr\s+)?(?:[cdes]s:)?"
    r"\[[^\]]+\]"
)
OPERAND = rf"(?:{REG}|{IMM}|{MEM})"

# A mnemonic as a whole word, then an operand as a whole word. Lower-case
# mnemonics only, so ordinary capitalised prose ("In", "And") is not a hit; the
# upper-case spelling is matched explicitly for ASM-style text.
PATTERN = re.compile(
    rf"(?<![\w.])(?:{MNEMONICS}|{MNEMONICS.upper()})\s+(?i:{OPERAND})(?![\w])"
    rf"(?:\s*,\s*(?i:{OPERAND}))?"
)
# English-word mnemonics ("in", "or", "and", "add", ...) collide with prose
# ("in DX:BX:AX", "SP, BP, SS, DS and CS"). In lower case they count only with
# two comma-joined operands, or (push/pop/call/int) with one register, memory
# or hex-immediate operand ("push ds", "int 21h"; not "push the limit" or
# "call 7 times"). Upper case always counts.
AMBIGUOUS = {
    "in", "or", "and", "not", "add", "sub", "test", "int", "out", "dec", "inc",
    "loop", "call", "push", "pop", "ret",
}
SINGLE_OPERAND_WORDS = {"push", "pop", "call", "int"}
HEX_IMM = r"(?:0x[0-9a-f]+|[0-9][0-9a-f]*h)"

# Jumps and calls with a label (@@2), relative (+2), register, memory or hex
# target, or a sized target ("jmp short x", "jmp far [bx]").
JMP_MN = r"(?:jmp|call|loop[a-z]*|jcxz|j(?:n?[abceglopsz]|[abgl]e))"
SIZE = r"(?:short|near|far)\s+(?:ptr\s+)?"
JMP_TARGET = rf"(?:[+-]\d+|@@\w+|{MEM}|{REG}|{HEX_IMM})"
JUMP = re.compile(
    rf"(?<![\w.])(?:{JMP_MN}|{JMP_MN.upper()})\s+"
    rf"(?:(?i:{SIZE})(?:(?i:{JMP_TARGET})|[A-Za-z_@][\w@]*)|(?i:{JMP_TARGET}))(?![\w])"
)

# REP-prefixed string operations.
STR_OPS = r"(?:movs|cmps|scas|lods|stos)[bwd]?"
REP_PREFIX = r"(?:rep|repe|repne|repz|repnz)"
REP = re.compile(
    rf"(?<![\w.])(?:{REP_PREFIX}\s+{STR_OPS}|{REP_PREFIX.upper()}\s+{STR_OPS.upper()})(?![\w])"
)

# hit text -> reason. Only a hit that names a SINGLE instruction as a
# description of tooling or behaviour may be listed; the tests below enforce
# it, and at most one allowlisted hit per line.
ALLOWLIST: dict[str, str] = {
    "INT 21h": "names the DOS call as a description of behaviour (exit, console output), one instruction, no Borland code",
    "INT 34h": "names the emulator interrupt vector range (INT 34h-3Dh) that Ghidra must treat as an instruction, tooling behaviour",
    "INT 3Eh": "names the emulator shortcut interrupt vector, tooling behaviour",
}


def _is_hit(match: re.Match[str]) -> bool:
    text = match.group(0)
    word = text.split()[0]
    if word.lower() in AMBIGUOUS and word == word.lower():
        if "," in text:
            return True
        operand = text[len(word):].strip()
        return word in SINGLE_OPERAND_WORDS and bool(
            re.fullmatch(rf"(?i:{REG}|{MEM}|{HEX_IMM})", operand)
        )
    return True


def scan_text(text: str) -> list[str]:
    spans = [
        (m.start(), m.end())
        for m in PATTERN.finditer(text)
        if _is_hit(m)
    ]
    for rx in (JUMP, REP):
        for m in rx.finditer(text):
            spans.append((m.start(), m.end()))
    # Keep the widest span where matches overlap, in text order.
    spans.sort(key=lambda t: (t[0], -t[1]))
    kept: list[tuple[int, int]] = []
    for st, en in spans:
        if kept and st < kept[-1][1]:
            if en > kept[-1][1]:
                kept[-1] = (kept[-1][0], en)
            continue
        kept.append((st, en))
    return [text[st:en] for st, en in kept]


def _files() -> list[Path]:
    out: list[Path] = []
    for g in SCAN_GLOBS:
        out.extend(p for p in ROOT.glob(g) if p.is_file())
    return sorted(set(out))


def test_scanner_flags_transcripts_and_spares_prose():
    assert scan_text("mov ax, 0x1234") == ["mov ax, 0x1234"]
    assert scan_text("cmp sp, [0x0A]") == ["cmp sp, [0x0A]"]
    assert scan_text("PUSH BP") == ["PUSH BP"]
    # jumps and calls with label, relative, sized, register or memory operands
    assert scan_text("then JNZ +2 here") == ["JNZ +2"]
    assert scan_text("then jmp short @@2 here") == ["jmp short @@2"]
    assert scan_text("then JC @@2 here") == ["JC @@2"]
    assert scan_text("then jmp far [bx] here") == ["jmp far [bx]"]
    assert scan_text("then call [bx+2] here") == ["call [bx+2]"]
    assert scan_text("then jmp short done here") == ["jmp short done"]
    # lower-case single-operand push/pop/call/int
    assert scan_text("then push ds here") == ["push ds"]
    assert scan_text("then pop bp here") == ["pop bp"]
    assert scan_text("then int 21h here") == ["int 21h"]
    assert scan_text("then call ax here") == ["call ax"]
    assert scan_text("then push [bp+4] here") == ["push [bp+4]"]
    # REP-prefixed string operations
    assert scan_text("a REPNE SCASB loop") == ["REPNE SCASB"]
    assert scan_text("a rep movsw loop") == ["rep movsw"]
    # prose and data that must pass
    assert scan_text("same reserve constant and the same exit path") == []
    assert scan_text("fixups (0x90,0x20,0x6) at offset 0x14; AX is clobbered") == []
    assert scan_text("in the 1990 build or 7 other builds") == []
    assert scan_text("results in DX:BX:AX; SP, BP, SS, DS and CS") == []
    assert scan_text("push the limit, then pop up; call 7 times; int the middle") == []
    assert scan_text("CALL near / RETF; the CALL target; a jump short of it") == []
    assert scan_text("repeat the scan; a rep of three") == []


def test_scanner_flags_x87_transcripts():
    assert scan_text("FLD ST0, FRNDINT") == ["FLD ST0"]
    assert scan_text("then FSTP ST1 here") == ["FSTP ST1"]
    assert scan_text("then fld st(0) here") == ["fld st(0)"]
    assert scan_text("FILD word ptr [bx]") == ["FILD word ptr [bx]"]
    assert scan_text("FXCH ST, ST(1)") == ["FXCH ST, ST(1)"]
    assert scan_text("FSTCW [bp-2]") == ["FSTCW [bp-2]"]
    assert scan_text("FLD qword ptr [si]") == ["FLD qword ptr [si]"]
    # A bare mnemonic run with no operands stays legal (ruling R1, pending the
    # user's citation question), and so does prose about the 8087 stack.
    assert scan_text("FRNDINT ... RETF") == []
    assert scan_text("load the chop word, FRNDINT, restore it, RETF") == []
    assert scan_text("the top of the 8087 stack (ST) after FSCALE") == []


def line_problems(line: str) -> list[str]:
    """Problems on one line: unlisted hits, or more than one hit at all."""
    hits = scan_text(line)
    out = [h for h in hits if h not in ALLOWLIST]
    if not out and len(hits) > 1:
        out = [f"{len(hits)} allowlisted hits on one line {hits!r}"]
    return out


def test_no_instruction_transcripts():
    files = _files()
    assert files, "scan found no files"
    bad = []
    for p in files:
        rel = p.relative_to(ROOT).as_posix()
        for line_no, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            for problem in line_problems(line):
                bad.append(f"{rel}:{line_no}: {problem}")
    assert not bad, "instruction transcripts in committed evidence:\n" + "\n".join(bad)


def test_allowlist_entries_have_reasons_and_are_single_instructions():
    for text, reason in ALLOWLIST.items():
        assert reason.strip(), text
        assert text.split()[0] == "INT", text
        assert len(scan_text(text)) == 1, text


def test_two_allowlisted_hits_on_one_line_fail():
    assert line_problems("sets INT 34h-3Dh") == []
    problems = line_problems("sets INT 34h-3Dh and INT 3Eh")
    assert len(problems) == 1 and "2 allowlisted hits" in problems[0]
