"""rtlsrc: label index of the RTL ASM source. Synthetic tests always run; the real-tree ones
skip when the Borland source is absent."""
import csv
import subprocess
import sys
from pathlib import Path

import pytest

from tpfidb import rtlsrc

ROOT = Path(__file__).resolve().parent.parent
RTL00 = ROOT / "local/round1/rtl00"
needs_rtl = pytest.mark.skipif(not (RTL00 / "CRT.ASM").exists(), reason="Borland input absent")


def _p(proc_text: str) -> str:
    return "CODE\tSEGMENT\tBYTE PUBLIC\n" + proc_text + "CODE\tENDS\n\tEND\n"


def test_labels_kinds_and_order():
    text = _p(
        "\tPUBLIC\tFoo\n"
        "Foo:\n"
        "\tXOR\tAX,AX\n"
        "Priv:\tINC\tAX\n"
        "@@1:\tDEC\tAX\n"
        "\tJNE\t@@1\n"
        "Tab:\tDB\t1,2\n"
        "Bar\tPROC\tFAR\n"
        "\tRET\n"
        "Bar\tENDP\n"
    )
    m = rtlsrc.parse_asm(text, "T")
    got = [(l.name, l.kind, l.line, l.order) for l in m.labels]
    assert got == [("Foo", "public", 3, 0), ("Priv", "internal", 5, 1), ("@@1", "local", 6, 2),
                   ("Tab", "data", 8, 3), ("Bar", "internal", 9, 4)]
    assert [l.directive for l in m.labels] == ["colon", "colon", "colon", "colon", "PROC"]
    assert m.instrs[0].labels == ("Foo",)
    assert m.instrs[1].labels == ("Priv",)


def test_if_false_branch_labels_are_dropped():
    text = _p(
        "    IF DPMIVersion\n"
        "Gone:\tNOP\n"
        "    ELSE\n"
        "Kept:\tINC\tAX\n"
        "      IFDEF _Windows_\n"
        "WinOnly:\tNOP\n"
        "      ELSE\n"
        "Real:\tDEC\tAX\n"
        "      ENDIF\n"
        "    ENDIF\n"
        "    IF NOT DPMIVersion AND NOT WindowsVersion\n"
        "Both:\tRET\n"
        "    ENDIF\n"
    )
    m = rtlsrc.parse_asm(text, "T")
    assert [l.name for l in m.labels] == ["Kept", "Real", "Both"]
    assert [i.mnemonic for i in m.instrs] == ["INC", "DEC", "RET"]
    m2 = rtlsrc.parse_asm(text, "T", {"WindowsVersion": 0, "DPMIVersion": 1})
    assert "Gone" in [l.name for l in m2.labels] and "Kept" not in [l.name for l in m2.labels]


def test_entry_exit_expand_like_se_asm():
    text = _p(
        "Foo:\n"
        "\tARG\tA,WORD,1\n"
        "\tARG\tB,DWORD,1\n"
        "\tLOC\tL,BYTE,4\n"
        "\tENTRY\tFAR\n"
        "\tNOP\n"
        "\tEXIT\n"
        "Near1:\n"
        "\tARG\tC,WORD,2\n"
        "\tENTRY\tNEAR\n"
        "\tEXIT\t4\n"
        "Win:\n"
        "\tENTRY\tWINFAR\n"
        "\tEXIT\n"
    )
    m = rtlsrc.parse_asm(text, "T")
    ops = [(i.mnemonic, i.operands) for i in m.instrs]
    assert ops[:7] == [("PUSH", "BP"), ("MOV", "BP,SP"), ("SUB", "SP,4"), ("NOP", ""),
                       ("MOV", "SP,BP"), ("POP", "BP"), ("RETF", "6")]
    assert ops[7:11] == [("PUSH", "BP"), ("MOV", "BP,SP"), ("POP", "BP"), ("RET", "4")]
    foo, near1, win = m.procs
    assert (foo.label, foo.frame, foo.args, foo.exit_bytes) == ("Foo", "far", [("A", 2), ("B", 4)], 6)
    assert (near1.frame, near1.args, near1.exit_bytes) == ("near", [("C", 4)], 4)
    assert (win.frame, win.exit_bytes) == ("far", 0)
    # WINFAR in a Windows build adds INC/DEC BP and the DS save
    w = rtlsrc.parse_asm(_p("Win:\n\tENTRY\tWINFAR\n\tEXIT\n"), "T",
                         {"WindowsVersion": 1, "DPMIVersion": 0})
    assert [(i.mnemonic, i.operands) for i in w.instrs] == [
        ("INC", "BP"), ("PUSH", "BP"), ("MOV", "BP,SP"), ("PUSH", "DS"), ("MOV", "SP,BP"),
        ("POP", "BP"), ("DEC", "BP"), ("RETF", "0")]


def test_in_out_comment_block_attached_to_next_label():
    text = _p(
        "; Something\n"
        "; In\tAX = x\n"
        ";\tBX = y\n"
        "; Out\tAX = r\n"
        "; Uses\tCX\n"
        "\n"
        "Foo:\n"
        "\tRET\n"
        "\n"
        "; Uses\tDX,SI\n"
        "Bar:\n"
        "\tRET\n"
        "Baz:\n"
        "\tRET\n"
    )
    m = rtlsrc.parse_asm(text, "T")
    foo, bar, baz = m.procs
    assert foo.comment_in == ["AX = x", "BX = y"]
    assert foo.comment_out == ["AX = r"]
    assert foo.uses == ["CX"]
    assert foo.comment_lines == (2, 6)
    assert bar.uses == ["DX", "SI"]
    assert baz.comment_lines is None and baz.comment_in == []


def test_canon_folds_conditional_jumps_and_rep():
    c = rtlsrc.CANON
    assert [c[x] for x in ("JE", "JNE", "JBE", "JB", "JNAE", "JAE", "JNB", "RETN", "SAL",
                           "REPZ", "REPNZ")] == [
        "JZ", "JNZ", "JNA", "JC", "JC", "JNC", "JNC", "RET", "SHL", "REPE", "REPNE"]
    text = _p("Foo:\n\tJE\tFoo\n\tREP\tSTOSW\n\tREPZ\n\tCMPSB\n\tSAL\tAX,1\n\tRETN\n"
              "\tREP\tCMPSW\n\tREP\tSCASB\n\tREPE\tSCASW\n\tREPNZ\tSCASB\n\tREP\tMOVSB\n\tREP\n\tSCASB\n")
    m = rtlsrc.parse_asm(text, "T")
    assert [i.mnemonic for i in m.instrs] == [
        "JZ", "REP STOSW", "REPE CMPSB", "SHL", "RET", "REPE CMPSW", "REPE SCASB", "REPE SCASW",
        "REPNE SCASB", "REP MOVSB", "REPE SCASB"]


def test_repe_before_non_comparing_string_op_is_rep():
    # ndisasm prints the F3 prefix as REP before MOVS/STOS/LODS, whatever the source spelled
    text = _p("Foo:\n\tREPE\tMOVSB\n\tREPZ\tSTOSW\n\tREPE\n\tLODSB\n\tREPNE\tMOVSW\n"
              "\tREPZ\tSCASW\n")
    m = rtlsrc.parse_asm(text, "T")
    assert [i.mnemonic for i in m.instrs] == [
        "REP MOVSB", "REP STOSW", "REP LODSB", "REPNE MOVSW", "REPE SCASW"]


def test_quiet_directives_emit_no_instruction():
    text = _p(
        "\t.8086\n\t.186\n\t.286\n\t.286P\n\t.386\n\t.386P\n\t.387\n\t.8087\n"
        "\tEMUL\n\tNOEMUL\n"
        "Foo\tPROC\tNEAR\n\tNOP\nFoo\tENDP\n"
        "Bar\tDW\t1,2\n"
        "Baz\tDB\t'x'\n"
        "\tNOP\n"
        "Seg2\tENDS\n"
    )
    m = rtlsrc.parse_asm(text, "T")
    assert [(i.mnemonic, i.labels) for i in m.instrs] == [("NOP", ("Foo",)), ("NOP", ())]
    assert [(l.name, l.kind) for l in m.labels] == [("Foo", "internal"), ("Bar", "data"),
                                                    ("Baz", "data")]


def test_ret_in_far_proc_is_retf():
    text = _p(
        "Far1\tPROC\tFAR\n\tRET\n\tRET\t4\n\tRETN\nFar1\tENDP\n"
        "Near1\tPROC\tNEAR\n\tRET\nNear1\tENDP\n"
        "Dflt\tPROC\n\tRET\n\tRETN\nDflt\tENDP\n"
    )
    m = rtlsrc.parse_asm(text, "T")
    assert [(i.mnemonic, i.operands) for i in m.instrs] == [
        ("RETF", ""), ("RETF", "4"), ("RET", ""), ("RET", ""), ("RET", ""), ("RET", "")]


def test_only_code_segment_statements():
    text = ("DATA\tSEGMENT\tWORD PUBLIC\n"
            "DataLbl:\tDW\t?\n"
            "\tMOV\tAX,1\n"
            "DATA\tENDS\n"
            "FOO_TEXT\tSEGMENT\tBYTE PUBLIC 'CODE'\n"
            "InCode:\tNOP\n"
            "FOO_TEXT\tENDS\n"
            "\tEND\n")
    m = rtlsrc.parse_asm(text, "T")
    assert [l.name for l in m.labels] == ["InCode"]
    assert [i.mnemonic for i in m.instrs] == ["NOP"]


def test_skipbyte_label_is_a_public_code_entry():
    text = _p("Skip:\n\n\tDB\t0B8H\t\t;MOV AX,imm\n\nReal:\n\tRET\nTab:\tDB\t0B8H\nT2:\tDB\t1,2\n")
    m = rtlsrc.parse_asm(text, "T")
    got = {l.name: (l.kind, l.skipbyte) for l in m.labels}
    assert got == {"Skip": ("public", True), "Real": ("internal", False),
                   "Tab": ("data", False), "T2": ("data", False)}
    assert [(i.mnemonic, i.operands, i.labels) for i in m.instrs] == [
        ("DB", "0B8H", ("Skip",)), ("RET", "", ("Real",))]


def test_tplabels_cli_synthetic(tmp_path):
    rtl = tmp_path / "rtl"
    rtl.mkdir()
    (rtl / "SE.ASM").write_text("Ignored:\n")
    (rtl / "AA.ASM").write_text(_p("\tPUBLIC\tFoo\nFoo:\n\tRET\nI:\tNOP\n@@1:\tNOP\nT:\tDB 1\n"))
    (rtl / "SYSTEM.PAS").write_text("{$L AA.OBJ}\n")
    out = tmp_path / "o.csv"
    r = subprocess.run([str(ROOT / "scripts/tplabels"), "--rtl", str(rtl),
                        "--out", str(out)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert r.stdout.splitlines()[-1] == (
        f"TPLABELS {rtl}: 1 modules, 4 labels (public 1, internal 1, data 1, local 1)")
    rows = list(csv.DictReader(out.open()))
    assert list(rows[0]) == ["module", "label", "kind", "directive", "order", "line", "link_pos", "skipbyte"]
    assert [(x["label"], x["kind"], x["link_pos"]) for x in rows] == [
        ("Foo", "public", "1"), ("I", "internal", "1"), ("@@1", "local", "1"), ("T", "data", "1")]
    assert subprocess.run([str(ROOT / "scripts/tplabels")], capture_output=True).returncode == 2


@needs_rtl
def test_crt_label_index_rtl00():
    m = rtlsrc.parse_asm((RTL00 / "CRT.ASM").read_bytes().decode("latin-1"), "CRT")
    code = [l for l in m.labels if l.kind in ("public", "internal")]
    assert len(code) == 39
    assert sum(1 for l in code if l.kind == "public") == 21
    assert (code[0].name, code[0].line) == ("Initialize", 70)
    assert (code[-1].name, code[-1].line) == ("Video", 931)


@needs_rtl
def test_fp48_procs():
    m = rtlsrc.parse_asm((RTL00 / "FP48.ASM").read_bytes().decode("latin-1"), "FP48")
    ra = next(p for p in m.procs if p.label == "RealAdd")
    assert any("R1" in s for s in ra.comment_in) and any("R2" in s for s in ra.comment_in)
    assert ra.uses == ["CX", "SI", "DI"]


@needs_rtl
def test_arg_count_rtl00():
    total = 0
    for p in sorted(RTL00.glob("*.ASM")):
        if p.name.upper() == "SE.ASM":
            continue
        m = rtlsrc.parse_asm(p.read_bytes().decode("latin-1"), p.stem.upper())
        total += sum(len(x.args) for x in m.procs)
    assert total == 108
    assert rtlsrc.label_index(RTL00)  # all modules parse


KNOWN = set("""ADC ADD AND CALL CBW CDQ CMPSB CMPSW CLC CLD CLI CMC CMP CWD DEC DIV FADD FBSTP FCHS FCLEX FCOMP
FCOMPP FDIV FIADD FIDIV FILD FIMUL FINIT FISTP FLD FLD1 FLDCW FLDENV FLDZ FMUL FNINIT FNSTCW
FNSTENV FPREM FRNDINT FSCALE FSQRT FSTCW FSTENV FSTP FSTSW FSUB FXAM FXCH IDIV IMUL IN INC INT
IRET JA JC JCXZ JG JL JMP JNA JNC JNG JNL JNS JNZ JS JZ LDS LEA LES LODSB LODSW LOOP LOOPNE MOV
MOVSB MOVSW MUL NEG NOP NOT OR OUT POP POPF PUSH PUSHF RCL RCR RET RETF ROL SAHF SAR SBB SCASB
SCASW SHL SHLD SHR SHRD STC STD STI STOSB STOSW SUB TEST VERR WAIT XCHG XOR""".split())
PSEUDO = {"DB", "SEGCS"}   # DB: skip-byte entry; SEGCS: the assembler's CS override


@needs_rtl
@pytest.mark.parametrize("tree", ["rtl00", "rtl01"])
def test_every_mnemonic_is_known_x86(tree):
    rtl = ROOT / "local/round1" / tree
    if not (rtl / "CRT.ASM").exists():
        pytest.skip("Borland input absent")
    seen = set()
    prefixed = set()
    for p in sorted(rtl.glob("*.ASM")):
        if p.name.upper() == "SE.ASM":
            continue
        for i in rtlsrc.parse_asm(p.read_bytes().decode("latin-1"), p.stem.upper()).instrs:
            words = i.mnemonic.split()
            seen.add(words[-1])
            assert len(words) <= 2, i
            if len(words) == 2:
                prefixed.add((words[0], words[1]))
    assert seen - KNOWN - PSEUDO == set()
    # prefix words: only the spellings ndisasm prints, each before the string ops it pairs with
    for pre, op in prefixed:
        assert pre in ("REP", "REPE", "REPNE"), (pre, op)
        assert op[:4] in ("MOVS", "STOS", "LODS", "CMPS", "SCAS"), (pre, op)
        if pre == "REPE":
            assert op[:4] in ("CMPS", "SCAS"), (pre, op)
        if pre == "REP":
            assert op[:4] in ("MOVS", "STOS", "LODS"), (pre, op)


def test_data_before_counts_active_code_data_only():
    m = rtlsrc.parse_asm(
        "DATA\tSEGMENT\tWORD PUBLIC\nVar\tDW\t?\nDATA\tENDS\n" + _p(
            "Tab\tDB\t1,2,'xyz'\n"          # 5 bytes before the first instruction
            "Foo:\n\tRET\n"
            "    IF WindowsVersion\n"
            "\tDD\t1,2\n"                  # false for real mode: not counted
            "    ELSE\n"
            "\tDB\t0EAH\n\tDD\t?\n"        # 1 + 4
            "    ENDIF\n"
            "Bar:\n\tRET\n"
            "\tDW\t3 DUP (1,2)\n"          # 12
            "Baz:\n\tRET\n"
            "\tDB\tCount DUP (0)\n"        # size not known
            "Qux:\n\tRET\n"
            "Tail\tDB\t9\n"),              # data at the segment's end: before no instruction
        "T")
    assert [i.line for i in m.instrs] == [7, 15, 18, 21]
    assert m.data_before == {0: 5, 1: 5, 2: 12, 3: None}


def test_data_before_is_unknown_across_padding():
    m = rtlsrc.parse_asm(_p("Foo:\n\tRET\n\tDB\t1\n\tEVEN\nBar:\n\tRET\nBaz:\n\tRET\n"), "T")
    assert m.data_before == {1: None}


def test_data_values_are_literal_bytes_or_none():
    m = rtlsrc.parse_asm(_p("Foo:\n\tRET\n\tDB\t1,0FFH,'ab'\n\tDW\t-32,2 DUP (1)\n"
                            "Bar:\n\tRET\n\tDD\t1.5\nBaz:\n\tRET\n\tDW\tFoo\nQux:\n\tRET\n"), "T")
    assert m.data_before == {1: 10, 2: 4, 3: 2}
    assert m.data_values == {1: bytes([1, 0xFF]) + b"ab" + bytes([0xE0, 0xFF, 1, 0, 1, 0]),
                             2: None, 3: None}
