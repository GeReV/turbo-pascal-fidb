"""protos: the prototype table extractor (Part B). Synthetic tests always run; synthetic
Pascal and ASM below are written for the tests, not copied. Real-tree tests skip when the
Borland inputs are absent."""
import csv
import json
import subprocess
import sys
from pathlib import Path

import pytest

from tpfidb import protos, rtlsrc

ROOT = Path(__file__).resolve().parent.parent
RTL00 = ROOT / "local/round1/rtl00"
RTL01 = ROOT / "local/round1/rtl01"
TP = ROOT / "local/tp"
LISTFID = ROOT / "local/r9/listfid.tsv"
SLUGS = ("55", "60-1990", "60-1991", "70", "701")


def _asm(body: str) -> str:
    return "CODE\tSEGMENT\tBYTE PUBLIC\n" + body + "CODE\tENDS\n\tEND\n"


def _decl(text: str, unit: str = "U") -> protos.PasDecl:
    decls = protos.parse_interface("unit U;\ninterface\n" + text + "\nimplementation\nend.\n",
                                   unit)
    assert len(decls) == 1, decls
    return decls[0]


# --- parse_interface ---------------------------------------------------------------------

def test_parse_interface_params_modes_and_result():
    text = ("unit Foo;\n"
            "{ a comment with procedure Fake(X: Word); inside }\n"
            "interface\n"
            "type\n"
            "  TThing = object\n"
            "    Size: Word;\n"
            "    procedure Grow(By: Integer); virtual;\n"
            "  end;\n"
            "procedure Alpha(A, B: Word; var C; const D: String;\n"
            "  var E: LongInt);\n"
            "function Beta: Boolean;\n"
            "function Gamma(X: Byte): Pointer; far;\n"
            "implementation\n"
            "procedure Hidden(Q: Word); begin end;\n"
            "end.\n")
    decls = protos.parse_interface(text, "Foo")
    by = {d.name: d for d in decls}
    assert set(by) == {"Grow", "Alpha", "Beta", "Gamma"}
    assert by["Grow"].owner == "TThing" and by["Grow"].line == 7
    a = by["Alpha"]
    assert a.owner is None and a.kind == "procedure" and a.line == 9 and a.result is None
    assert a.params == [("A", "", "Word"), ("B", "", "Word"), ("C", "var", ""),
                        ("D", "const", "String"), ("E", "var", "LongInt")]
    assert by["Beta"].params == [] and by["Beta"].result == "Boolean"
    assert by["Gamma"].result == "Pointer" and by["Gamma"].params == [("X", "", "Byte")]
    assert all(d.unit == "Foo" for d in decls)


# --- stack_layout ------------------------------------------------------------------------

def test_stack_layout_pascal_order_far():
    d = _decl("procedure P(A: Word; var B: Byte; C: LongInt);")
    assert protos.stack_layout(d, far=True) == [
        ("A", "uint16", 12), ("B", "ptr(uint8)", 8), ("C", "int32", 4)]
    # near: return address is 2 bytes
    assert protos.stack_layout(d, far=False) == [
        ("A", "uint16", 10), ("B", "ptr(uint8)", 6), ("C", "int32", 2)]


def test_byte_value_param_takes_a_word():
    d = _decl("procedure P(A: Byte; B: Char; C: Word);")
    assert protos.stack_layout(d, far=True) == [
        ("A", "uint8", 8), ("B", "char", 6), ("C", "uint16", 4)]


def test_large_value_param_is_a_far_pointer():
    d = _decl("procedure P(S: String; var F: Text);")
    assert protos.stack_layout(d, far=True) == [
        ("S", "ptr(pstr[256])", 8), ("F", "ptr(TextRec)", 4)]


def test_small_string_value_param_is_hand():
    text = ("unit U;\ninterface\ntype\n  S3 = string[3];\n"
            "procedure P(X: S3);\nimplementation\nend.\n")
    d = protos.parse_interface(text, "U")[0]
    assert protos.stack_layout(d, far=True, aliases=protos.type_aliases(text)) is None


def test_real_value_param_is_hand():
    for t in ("Real", "Single", "Double", "Extended", "Comp"):
        assert protos.stack_layout(_decl(f"procedure P(X: {t});"), far=True) is None
    # by reference it is a pointer, and fine
    assert protos.stack_layout(_decl("procedure P(var X: Real);"), far=True) == [
        ("X", "ptr(Real48)", 4)]


def test_const_small_param_is_hand():
    assert protos.stack_layout(_decl("procedure P(const X: Word);"), far=True) is None
    assert protos.stack_layout(_decl("procedure P(const X: LongInt);"), far=True) is None
    assert protos.stack_layout(_decl("procedure P(const S: String);"), far=True) == [
        ("S", "ptr(pstr[256])", 4)]


def test_method_is_hand():
    text = "type T = object\n  procedure M(X: Word);\nend;"
    d = _decl(text)
    assert d.owner == "T"
    assert protos.stack_layout(d, far=True) is None


def test_untyped_unmapped_and_result_kinds_are_hand():
    assert protos.stack_layout(_decl("procedure P(var X);"), far=True) is None
    assert protos.stack_layout(_decl("procedure P(var R: Registers);"), far=True) is None
    assert protos.stack_layout(_decl("function F: String;"), far=True) is None
    assert protos.stack_layout(_decl("procedure P(A: array of Word);"), far=True) is None
    assert protos.stack_layout(_decl("procedure P(var S: OpenString);"), far=True) is None


def test_alias_types_from_the_same_interface():
    text = ("unit U;\ninterface\nconst\n  Limit = Word;\ntype\n  TagStr = string[19];\n"
            "  PWord = ^Word;\n  Small = Word;\n  PRec = ^TRec;\n"
            "  TCb = procedure(var X: Word);\n  Late = LongInt;\nvar\n  Odd = Word;\n"
            "procedure P(S: TagStr; Q: PWord; N: Small; R: PRec);\n"
            "function F: PRec;\nimplementation\nend.\n")
    aliases = protos.type_aliases(text)
    # type sections only: the const `Limit = Word` is not a type; a procedural type does not
    # end the section
    assert "limit" not in aliases and aliases["late"] == "LongInt"
    d, f = protos.parse_interface(text, "U")
    # a pointer to an unresolved record is the generic far pointer `ptr`
    assert protos.stack_layout(d, far=True, aliases=aliases) == [
        ("S", "ptr(pstr[20])", 14), ("Q", "ptr(uint16)", 10), ("N", "uint16", 8),
        ("R", "ptr", 4)]
    assert protos.result_location(f.result, aliases) == ("ptr", "DX:AX")


def test_pascal_result_locations():
    assert protos.result_location("Boolean") == ("bool8", "AL")
    assert protos.result_location("Word") == ("uint16", "AX")
    assert protos.result_location("LongInt") == ("int32", "DX:AX")
    assert protos.result_location("Pointer") == ("ptr(void)", "DX:AX")
    assert protos.result_location("Real") == ("Real48", "DX:BX:AX")
    assert protos.result_location("String") is None
    assert protos.result_location("Double") is None


# --- ASM ---------------------------------------------------------------------------------

_ARG_ASM = _asm(
    "Foo:\n"
    "\tARG\tFirst,WORD,1\n"
    "\tARG\tSecond,DWORD,1\n"
    "\tARG\tThird,BYTE,6\n"
    "\tENTRY\tFAR\n"
    "\tMOV\tAX,First\n"
    "\tEXIT\n"
    "Bar:\n"
    "\tARG\tOnly,WORD,1\n"
    "\tENTRY\tNEAR\n"
    "\tEXIT\t4\n")


def test_arg_proto_offsets_and_exit_check():
    mod = rtlsrc.parse_asm(_ARG_ASM, "SYN")
    foo = next(p for p in mod.procs if p.label == "Foo")
    row = protos.arg_proto(foo, "SYN.ASM")
    assert row.kind == "pascal_far" and row.source_kind == "asm_arg"
    # total 12; entry-relative: far return address 0..3, first ARG at the highest offset
    assert row.params == "First:uint16:stack+14;Second:uint32:stack+10;Third:uint8[6]:stack+4"
    assert row.source == "SYN.ASM:3" and row.reviewer == "pending"


def test_arg_and_pascal_layouts_agree():
    mod = rtlsrc.parse_asm(_asm("P:\n\tARG\tA,WORD,1\n\tARG\tB,DWORD,1\n\tARG\tC,DWORD,1\n"
                                "\tENTRY\tFAR\n\tEXIT\n"), "SYN")
    row = protos.arg_proto(mod.procs[0], "SYN.ASM")
    lay = protos.stack_layout(_decl("procedure P(A: Word; var B: Byte; C: LongInt);"), far=True)
    assert [f"stack+{o}" for _, _, o in lay] == [p.split(":")[-1] for p in row.params.split(";")]


def test_entry_without_arg_or_in_is_hand():
    # a frame and locals, but no ARG and no `; In` line: no ARG does not mean no parameters
    mod = rtlsrc.parse_asm(_asm("Kern PROC FAR\n\tLOC\tTmp,WORD,2\n\tENTRY\tFAR\n"
                                "\tMOV\tAX,Tmp\n\tEXIT\nKern ENDP\n"), "SYN")
    row = protos.asm_row(mod.procs[0], "SYN.ASM", PSEUDO, mod)
    assert row.source_kind == "hand" and row.params == "" and row.kind == "unknown"
    assert row.reason == "no prototype source" and row.distance == "far"   # EXIT of ENTRY FAR


def test_byte_pair_arg_is_one_byte_in_a_word_slot():
    mod = rtlsrc.parse_asm(_asm("Pick PROC NEAR\n\tARG\tWhich,BYTE,2\n\tARG\tBuf,DWORD,1\n"
                                "\tENTRY\tFAR\n\tEXIT\nPick ENDP\nAfter:\n\tRET\n"), "SYN")
    row = protos.asm_row(mod.procs[0], "SYN.ASM", PSEUDO, mod)
    assert row.params == "Which:uint8:stack+8;Buf:uint32:stack+4"
    assert row.distance == "far"


def test_dword_arg_loaded_by_les_or_lds_is_a_far_pointer():
    # Synthetic: Gauge's RecP is loaded by name (LES); its Mark only read as words, and the
    # next routine's load of a same-named ARG does not count for Gauge (spans are per
    # routine). Other's Mark is loaded by name in lower case; its Span by frame slot [BP+6]
    # (entry offset 4 + 2) inside the frameless near helper Help that Other CALLs. Framed,
    # a helper with its own BP would not count (Owned).
    mod = rtlsrc.parse_asm(_asm(
        "Gauge:\n\tARG\tRecP,DWORD,1\n\tARG\tMark,DWORD,1\n\tENTRY\tFAR\n"
        "\tLES\tDI,RecP\n\tMOV\tAX,Mark.w0\n\tEXIT\n"
        "Other:\n\tARG\tMark,DWORD,1\n\tARG\tSpan,DWORD,1\n\tENTRY\tFAR\n"
        "\tlds\tsi,mark\n\tCALL\tHelp\n\tCALL\tOwned\n\tEXIT\n"
        "Third:\n\tARG\tTag,DWORD,1\n\tENTRY\tFAR\n\tCALL\tOwned\n\tEXIT\n"
        "Help:\n\tLES\tDI,[BP+6]\n\tRET\n"
        "Owned:\n\tPUSH\tBP\n\tMOV\tBP,SP\n\tLES\tDI,[BP+6]\n\tPOP\tBP\n\tRET\n"),
        "SYN")
    gauge, other, third = mod.procs[0], mod.procs[1], mod.procs[2]
    assert set(protos.pointer_args(mod, gauge)) == {"RecP"}
    got = protos.pointer_args(mod, other)
    assert set(got) == {"Mark", "Span"}
    assert got["Span"] == next(i.line for i in mod.instrs if "Help" in i.labels)
    assert protos.pointer_args(mod, third) == {}     # Owned has its own frame
    row = protos.asm_row(gauge, "SYN.ASM", PSEUDO, mod)
    assert row.params == "RecP:ptr:stack+8;Mark:uint32:stack+4"
    assert protos.asm_row(other, "SYN.ASM", PSEUDO, mod).params == \
        "Mark:ptr:stack+8;Span:ptr:stack+4"
    # without the module (no span to read) the width rule alone applies
    assert protos.arg_proto(gauge, "SYN.ASM").params == "RecP:uint32:stack+8;Mark:uint32:stack+4"


def test_pointer_args_frame_slots_halves_and_framed_helpers():
    # Synthetic. Near frame: entry offset 2, so the first slot is [BP+4] (Close's Hook, via
    # the frameless helper Peek). SS:[BP+k] is the same slot (Far's Ref at [BP+6]). Halves:
    # Halfs' Rec is read as .ofs and .seg (a pointer); its Count only as .w0/.w2 (a number);
    # Slot's Box is read as [BP+6].seg in the frameless helper Nib. Alone's Tag would be
    # [BP+6] in Boxed, but Boxed sets up its own frame, so nothing counts.
    mod = rtlsrc.parse_asm(_asm(
        "Close:\n\tARG\tHook,DWORD,1\n\tENTRY\tNEAR\n\tCALL\tPeek\n\tEXIT\n"
        "Far:\n\tARG\tRef,DWORD,1\n\tENTRY\tFAR\n\tLDS\tSI,SS:[BP+6]\n\tEXIT\n"
        "Halfs:\n\tARG\tRec,DWORD,1\n\tARG\tCount,DWORD,1\n\tENTRY\tFAR\n"
        "\tPUSH\tRec.seg\n\tMOV\tAX,Rec.ofs\n\tMOV\tCX,Count.w0\n\tMOV\tDX,Count.w2\n\tEXIT\n"
        "Slot:\n\tARG\tBox,DWORD,1\n\tENTRY\tFAR\n\tCALL\tNib\n\tEXIT\n"
        "Alone:\n\tARG\tTag,DWORD,1\n\tENTRY\tFAR\n\tCALL\tBoxed\n\tEXIT\n"
        "Peek:\n\tLES\tDI,[BP+4]\n\tRET\n"
        "Nib:\n\tMOV\tAX,[BP+6].seg\n\tRET\n"
        "Boxed:\n\tPUSH\tBP\n\tMOV\tBP,SP\n\tLES\tDI,[BP+6]\n\tPOP\tBP\n\tRET\n"),
        "SYN")
    close, far, halfs, slot, alone = mod.procs[:5]
    line = {lab: next(i.line for i in mod.instrs if lab in i.labels)
            for lab in ("Peek", "Nib")}
    assert protos.pointer_args(mod, close) == {"Hook": line["Peek"]}
    assert set(protos.pointer_args(mod, far)) == {"Ref"}
    assert set(protos.pointer_args(mod, halfs)) == {"Rec"}
    assert protos.pointer_args(mod, slot) == {"Box": line["Nib"]}
    assert protos.pointer_args(mod, alone) == {}


def test_pair_pointer_override():
    row = protos.ProtoRow("System.ReadText", "register", "AX:uint16:AX;DX_DI:uint32:DX:DI",
                          source="X.ASM:4", source_kind="asm_comment", distance="near")
    assert protos._pair_pointer(row).params == "AX:uint16:AX;DX_DI:ptr:DX:DI"
    with pytest.raises(ValueError):          # already ptr, or gone: the override is stale
        protos._pair_pointer(row)


def test_register_pair_named_a_pointer_is_ptr():
    # Synthetic: a pair whose role phrase ends in "pointer" is a far pointer; "Pointer size"
    # is a size; a single register named a pointer keeps its word type
    mod = rtlsrc.parse_asm(_asm(
        "; In\tAX    = Callback pointer\n;\tES:BX = Record pointer\n"
        ";\tDX:SI = Pointer\n;\tBX:CX = Pointer size\n; Out\tDX:AX = Block pointer\n"
        "Take:\n\tRET\n"), "SYN")
    row = protos.register_proto(mod.procs[0], PSEUDO, "SYN.ASM")
    assert row.params == ("AX:uint16:AX;ES_BX:ptr:ES:BX;DX_SI:ptr:DX:SI;"
                          "BX_CX:uint32:BX:CX")
    assert row.returns == "ptr:DX:AX"
    protos.check_cells(protos.row_cells(row), {h: i for i, h in enumerate(protos.PROTO_HEADER)})
    assert protos._storage("ES_BX", "ptr", "ES:BX") == {"registers": ["ES", "BX"]}


def test_return_distance_far_near_empty():
    mod = rtlsrc.parse_asm(_asm(
        "Far1:\n\tTEST\tAX,AX\n\tJZ\t@@1\n\tRETF\n@@1:\tRETF\t2\n"    # all RETF
        "Near1:\n\tRET\n"                                                     # all RET
        "Mixed:\n\tJZ\t@@2\n\tRET\n@@2:\tRETF\n"                          # mixed
        "Falls:\n\tINC\tAX\n"                                                # falls through
        "Jumps:\n\tJMP\tFar1\n"                                              # jumps out
        "Alias1:\nAlias2:\tRET\n"), "SYN")                                   # shared address
    d = {p.label: protos.return_distance(mod, p) for p in mod.procs}
    assert d == {"Far1": "far", "Near1": "near", "Mixed": "", "Falls": "", "Jumps": "",
                 "Alias1": "near", "Alias2": "near"}


def test_asm_arg_distance_must_agree_with_kind():
    mod = rtlsrc.parse_asm(_asm("Bad:\n\tARG\tA,WORD,1\n\tENTRY\tFAR\n\tRET\t2\n"
                                "\tEXIT\n"), "SYN")
    row = protos.asm_row(mod.procs[0], "SYN.ASM", PSEUDO, mod)
    assert row.source_kind == "hand" and row.reason == "distance disagrees with kind"
    assert row.params == "" and row.kind == "unknown"


def test_arg_exit_mismatch_is_hand():
    mod = rtlsrc.parse_asm(_ARG_ASM, "SYN")
    bar = next(p for p in mod.procs if p.label == "Bar")
    row = protos.arg_proto(bar, "SYN.ASM")
    assert row.source_kind == "hand" and row.params == "" and row.source == "SYN.ASM:10"
    assert "exit" in row.reason


_REG_ASM = _asm(
    "; Synthetic kernel\n"
    "; In\tR1 = left\n"
    ";\tR2 = right\n"
    "; Out\tR1 = sum\n"
    ";\tCF = 1 when it overflowed\n"
    "; Uses\tCX,SI,DI\n"
    "\n"
    "Add6:\n"
    "\tRETF\n"
    "; In\tAL = thing\n"
    ";\tES:DI = where\n"
    "; Out\tZF = 1 if found\n"
    "; Uses\tNone\n"
    "Look:\n"
    "\tRET\n")

PSEUDO = {"R1": "DX:BX:AX", "R2": "DI:SI:CX"}


def test_register_proto_pseudo_registers():
    mod = rtlsrc.parse_asm(_REG_ASM, "SYN")
    add = next(p for p in mod.procs if p.label == "Add6")
    row = protos.register_proto(add, PSEUDO, "SYN.ASM")
    assert row is not None and row.kind == "register" and row.source_kind == "asm_comment"
    assert row.params == "R1:Real48:DX:BX:AX;R2:Real48:DI:SI:CX"
    assert row.returns == "Real48:DX:BX:AX"
    assert row.flags_out == "CF" and row.clobbers == "CX;SI;DI"
    assert row.source == "SYN.ASM:2"   # the comment block's first line
    look = next(p for p in mod.procs if p.label == "Look")
    row = protos.register_proto(look, PSEUDO, "SYN.ASM")
    assert row.params == "AL:uint8:AL;ES_DI:uint32:ES:DI"
    assert row.returns == "" and row.flags_out == "ZF" and row.clobbers == "none"
    # comment prose never reaches the row
    cells = ",".join(protos.row_cells(row))
    assert "thing" not in cells and "where" not in cells


def test_stack_comment_operand_is_hand():
    for line in ("; In\t[SP+4] = value\n", "; In\tST(0) = value\n", "; In\tthe value\n",
                 "; In\tAX = a\n; Out\tAX = b\n;\tDX = c\n", "; In\tAX = a\n; Out\tSP = s\n"):
        mod = rtlsrc.parse_asm(_asm(line + "X:\n\tRET\n"), "SYN")
        assert protos.register_proto(mod.procs[0], PSEUDO, "SYN.ASM") is None, line


# --- structs -----------------------------------------------------------------------------

# A made-up layout: the field names and offsets are invented for the test; structs() keys
# only on the record names, the `f` prefix of an EQU and `fRecSize`.
_DOS = ("unit Dos;\ninterface\ntype\n"
        "  FileRec = record Alpha: Word; Beta: array[1..6] of Byte;\n"
        "    Gamma: array[0..3] of Char; end;\n"
        "  Buf = array[0..7] of Char;\n"
        "  TextRec = record Alpha, Delta: Word; Eps: Pointer;\n"
        "    Gamma: array[0..3] of Char; Tail: Buf; end;\n"
        "implementation\nend.\n")
_SE = ("fAlpha EQU (WORD PTR 0)\nfDelta EQU (WORD PTR 2)\nfEps EQU (DWORD PTR 4)\n"
       "fGamma EQU (BYTE PTR 8)\nfTail EQU (BYTE PTR 12)\nfRecSize EQU 20\n")


def test_structs_layout():
    rows = protos.structs(_SE, _DOS)
    d = {(s, f): (o, n) for s, f, o, n in rows}
    assert d[("FileRec", "Beta")] == (2, 6) and d[("FileRec", "Gamma")] == (8, 4)
    assert d[("TextRec", "Delta")] == (2, 2) and d[("TextRec", "Eps")] == (4, 4)
    assert d[("TextRec", "Tail")] == (12, 8)
    assert d[("Real48", "")] == (0, 6)


def test_structs_disagreement_raises():
    with pytest.raises(ValueError, match="fGamma"):        # starts no TextRec field
        protos.structs(_SE.replace("(BYTE PTR 8)", "(BYTE PTR 9)"), _DOS)
    with pytest.raises(ValueError, match="fGamma.*FileRec"):   # TextRec fine, FileRec not
        protos.structs(_SE, _DOS.replace("array[1..6] of Byte", "array[1..5] of Byte"))
    with pytest.raises(ValueError, match="fRecSize"):
        protos.structs(_SE.replace("EQU 20", "EQU 22"), _DOS)
    with pytest.raises(ValueError, match="fDelta"):
        protos.structs(_SE.replace("(WORD PTR 2)", "(DWORD PTR 2)"), _DOS)


# --- rows_for ----------------------------------------------------------------------------

def _sources():
    iface = ("unit Crt;\ninterface\nprocedure MoveTo(P, Q: Byte);\nfunction WhereNow: Byte;\n"
             "procedure Mystery(var R);\nimplementation\nend.\n")
    asm = rtlsrc.parse_asm(_ARG_ASM + _REG_ASM.replace("Add6", "Add6x"), "SYN")
    return protos.Sources(
        interfaces={"CRT": protos.Interface("CRT.INT", protos.parse_interface(iface, "Crt"),
                                            {})},
        asm={"SYN": asm}, crt_module=None, system_modules=["SYN"], where={}, pseudo=PSEUDO)


def test_one_row_per_fid_name():
    names = ["Crt.MoveTo", "CRT.WHERENOW", "Crt.Mystery", "Crt.Nowhere", "System.Foo",
             "System.Add6x", "System.Bar", "System.Missing", "Graph.Line"]
    rows = protos.rows_for("70", names + ["Crt.MoveTo"], _sources())
    assert [r.name for r in rows] == sorted(set(names))
    by = {r.name: r for r in rows}
    assert by["Crt.MoveTo"].source_kind == "pas_interface"
    assert by["Crt.MoveTo"].params == "P:uint8:stack+6;Q:uint8:stack+4"
    assert by["Crt.MoveTo"].kind == "pascal_far" and by["Crt.MoveTo"].source == "CRT.INT:3"
    assert by["Crt.MoveTo"].distance == "far"
    assert by["CRT.WHERENOW"].returns == "uint8:AL"
    # an untyped var: hand, filled by convention (a) with the heading's citation
    assert by["Crt.Mystery"].source_kind == "hand" and by["Crt.Mystery"].source == "CRT.INT:5"
    assert by["Crt.Mystery"].params == "R:ptr:stack+4" and by["Crt.Mystery"].basis == "convention"
    assert by["System.Foo"].source_kind == "asm_arg"
    assert by["System.Add6x"].source_kind == "asm_comment"
    # (c): unknown, cells empty, the reason and the original citation in `source`
    assert by["System.Bar"].source == "unknown: exit mismatch (SYN.ASM:10)"
    assert by["Crt.Nowhere"].source == "unknown: not in interface"
    assert by["System.Missing"].source == "unknown: no label"
    assert by["Graph.Line"].source == "unknown: no interface text"
    for n in ("Crt.Nowhere", "System.Missing", "Graph.Line", "System.Bar"):
        assert by[n].source_kind == "hand" and by[n].params == "" and by[n].returns == ""
        assert by[n].kind == "unknown" and by[n].basis == "unknown"
    assert all(r.reviewer == "pending" for r in rows)


def test_listfid_names_by_library(tmp_path):
    p = tmp_path / "l.tsv"
    p.write_text("FIDLIB\tTurbo Pascal\t7.0 (1992)\treal-mode\tx86:LE:16:Real Mode\n"
                 "FIDFUNC\tTurbo Pascal:7.0 (1992):real-mode\tCrt.A\t1\t2\n"
                 "FIDFUNC\tTurbo Pascal:7.0 (1992):real-mode\tCrt.A\t3\t2\n"
                 "FIDFUNC\tTurbo Pascal:5.5:real-mode\tCrt.B\t1\t2\n")
    assert protos.listfid_names(p, "70") == (["Crt.A", "Crt.A"])
    assert protos.listfid_names(p, "55") == ["Crt.B"]


def _unit(name: str, decl: str) -> str:
    return f"unit {name};\ninterface\n{decl}\nimplementation\nend.\n"


def test_own_unit_pas_wins_over_rtl_pas(tmp_path):
    own, rtl = tmp_path / "own", tmp_path / "rtl00"
    own.mkdir()
    rtl.mkdir()
    (own / "BOX.PAS").write_text(_unit("Box", "\nfunction Ask(Msg: String): Word;"))
    (own / "DEMO.PAS").write_text("program Demo;\nbegin end.\n")   # not a unit: ignored
    (rtl / "BOX.PAS").write_text(_unit("Box", "function Ask(const Msg: String): Word;"))
    (rtl / "ONLY.PAS").write_text(_unit("Only", "procedure Go(X: Word);"))
    src = protos.load_sources("60-1990", own, rtl, tmp_path)
    rows = {r.name: r for r in protos.rows_for("60-1990", ["Box.Ask", "Only.Go"], src)}
    assert rows["Box.Ask"].source == "BOX.PAS:4" and not rows["Box.Ask"].rtl_pas
    assert rows["Only.Go"].source == "rtl00/ONLY.PAS:3" and rows["Only.Go"].rtl_pas
    assert rows["Only.Go"].params == "X:uint16:stack+4"


def test_read_table_kind_validation(tmp_path):
    def table(kind, sk, dist=""):
        p = tmp_path / f"{kind}-{sk}-{dist}.csv"
        src = "unknown: why" if kind == "unknown" else "SYN.ASM:3"
        with open(p, "w", newline="") as f:
            w = csv.writer(f, lineterminator="\n")
            w.writerow(protos.PROTO_HEADER)
            w.writerow(["U.X", kind, dist, "", "", "", "", src, sk, "pending"])
        return p
    assert protos.read_table(table("unknown", "hand"))
    assert protos.read_table(table("pascal_far", "asm_arg", "far"))
    for kind, sk, dist in (("", "hand", ""), ("unknown", "asm_arg", ""),
                           ("pascal_far", "nope", ""), ("pascal_far", "asm_arg", "middle")):
        with pytest.raises(ValueError):
            protos.read_table(table(kind, sk, dist))


def test_cli_refuses_reviewed_rows(tmp_path):
    out = tmp_path / "p.csv"
    with open(out, "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(protos.PROTO_HEADER)
        w.writerow(["Crt.X", "pascal_far", "far", "", "", "", "", "CRT.INT:3", "hand",
                    "controller+review"])
    r = subprocess.run([sys.executable, str(ROOT / "scripts/tpprotos"), "table", "--slug", "70",
                        "--listfid", str(tmp_path / "none.tsv"), "--int-dir", str(tmp_path),
                        "--rtl", str(tmp_path), "--out", str(out),
                        "--structs", str(tmp_path / "s.csv")],
                       capture_output=True, text=True)
    assert r.returncode == 3 and "reviewed rows" in r.stderr, r.stderr


# --- hand rows (Task 9) ------------------------------------------------------------------

def _conv(text: str, far: bool = True, aliases=None):
    return protos.convention_layout(_decl(text), far, aliases)


def test_convention_var_untyped_or_unmapped_is_a_far_pointer():
    assert _conv("procedure P(var X; var R: Registers; N: Word);") == (
        "X:ptr:stack+10;R:ptr:stack+6;N:uint16:stack+4", "", "")
    # a mapped var keeps its type, as under the passing rule
    assert _conv("procedure P(var X; var W: Word);")[0] == "X:ptr:stack+8;W:ptr(uint16):stack+4"


def test_convention_real_value_and_small_const():
    # Real by value: 6 bytes; small const ordinal/pointer: by value like a value param
    assert _conv("procedure P(X: Real; const B: Byte; const L: LongInt; var F);") == (
        "X:Real48:stack+14;B:uint8:stack+12;L:int32:stack+8;F:ptr:stack+4", "", "")
    assert _conv("procedure P(var F; X: Real);", far=False)[0] == "F:ptr:stack+8;X:Real48:stack+2"


def test_convention_string_result_pointer_sits_above_the_params():
    params, returns, why = _conv("function F(A: Word; var B): String;")
    assert (params, returns, why) == ("A:uint16:stack+8;B:ptr:stack+4", "ptr(pstr[256]):stack+10",
                                      "")
    # the caller-retained pointer is not popped: RETF 6
    assert protos.param_bytes("pascal_far", params, returns) == 6
    text = ("unit U;\ninterface\ntype\n  TagStr = string[19];\n"
            "function G: TagStr;\nimplementation\nend.\n")
    d = protos.parse_interface(text, "U")[0]
    assert protos.convention_layout(d, True, protos.type_aliases(text)) == (
        "", "ptr(pstr[20]):stack+4", "")


def test_convention_leaves_the_uncovered_unknown():
    text = ("unit U;\ninterface\ntype\n  S3 = string[3];\n"
            "procedure P(X: S3);\nimplementation\nend.\n")
    d = protos.parse_interface(text, "U")[0]
    assert protos.convention_layout(d, True, protos.type_aliases(text))[2]
    for t in ("procedure P(X: Single);", "procedure P(X: Double);", "procedure P(X: Comp);",
              "procedure P(Pat: FillPatternType);", "procedure P(const R: TRect);",
              "procedure P(const X);", "procedure P(A: array of Word);",
              "procedure P(const X: Single);", "function F: Double;", "function F: TRect;"):
        params, returns, why = _conv(t)
        assert why and params == "" and returns == "", t
    d = _decl("type T = object\n  procedure M(var X);\nend;")
    assert protos.convention_layout(d, True)[2] == "method"
    # open parameters carry a hidden High word: never a bare 4-byte pointer
    for t in ("procedure P(var S: OpenString);", "procedure P(var A: array of Word);",
              "procedure P(const A: array of Byte);", "procedure P(S: openstring);"):
        assert _conv(t) == ("", "", "open array or string param"), t


def test_convention_agrees_with_the_passing_rule_where_both_apply():
    for t in ("procedure P(A: Word; var B: Byte; C: LongInt);",
              "procedure P(S: String; var F: Text; const T: String);",
              "function F(X: Byte): Pointer;", "function F(var X: Real): Real;"):
        d = _decl(t)
        for far in (True, False):
            lay = protos.stack_layout(d, far)
            params, _, why = protos.convention_layout(d, far)
            assert not why and params == ";".join(f"{n}:{ty}:stack+{o}" for n, ty, o in lay), t


def test_param_bytes_contiguous_slots():
    assert protos.param_bytes("pascal_far", "A:uint8:stack+10;B:uint8[6]:stack+4") == 8
    assert protos.param_bytes("pascal_near", "A:uint16:stack+6;B:uint32:stack+2") == 6
    assert protos.param_bytes("pascal_far", "") == 0
    assert protos.param_bytes("pascal_far", "", "uint32:stack+4") == 0
    for params, returns in (("A:uint16:stack+8", ""),                 # gap below
                            ("A:uint16:stack+6;B:uint16:stack+6", ""),  # overlap
                            ("A:uint16:AX", ""),                       # a register
                            ("A:uint16:stack+4", "ptr:stack+8")):      # result not adjacent
        with pytest.raises(ValueError):
            protos.param_bytes("pascal_far", params, returns)


def _hand_rows():
    return [protos.ProtoRow("S.Reg", distance="far", source="X.ASM:1", reason="no prototype source"),
            protos.ProtoRow("S.Stk", distance="far", source="X.ASM:9", reason="comment operand"),
            protos.ProtoRow("S.Arg", "pascal_far", distance="far", source="X.ASM:20",
                            reason="exit mismatch"),
            protos.ProtoRow("S.Ret", distance="", source="X.ASM:30", reason="exit mismatch"),
            protos.ProtoRow("S.Done", "pascal_far", "A:uint16:stack+4", source="X.ASM:40",
                            source_kind="asm_arg", distance="far")]


def _h(name, params="", returns="", flags="", clob="", source="X.ASM:2-4"):
    return {name: dict(zip(protos.HAND_HEADER, (name, params, returns, flags, clob, source)))}


def test_apply_hand_fills_and_derives_the_kind():
    rows = _hand_rows()
    hand = {**_h("S.Reg", "R1:Real48:DX:BX:AX", "Real48:DX:BX:AX", "", "CX;SI;DI",
                 "X.ASM:2-3;X.ASM:7"),
            **_h("S.Stk", "stk6:uint32:stack+6;stk4:uint16:stack+4", "", "ZF"),
            **_h("S.Arg", "I:uint16:stack+4", "ptr(pstr[256]):stack+6"),
            **_h("S.Ret", source="unknown: caller-retained argument")}
    protos.apply_hand(rows, hand)
    protos.finalize_unknown(rows)
    by = {r.name: r for r in rows}
    assert by["S.Reg"].kind == "register" and by["S.Reg"].basis == "source"
    assert by["S.Reg"].source == "X.ASM:2-3;X.ASM:7" and by["S.Reg"].clobbers == "CX;SI;DI"
    assert by["S.Stk"].kind == "pascal_far" and by["S.Stk"].flags_out == "ZF"   # from distance
    assert by["S.Arg"].kind == "pascal_far" and by["S.Arg"].returns == "ptr(pstr[256]):stack+6"
    assert by["S.Ret"].source == "unknown: caller-retained argument (X.ASM:30)"
    assert by["S.Ret"].kind == "unknown" and by["S.Ret"].params == ""
    assert by["S.Done"].source_kind == "asm_arg" and by["S.Done"].basis == ""


def test_apply_hand_refuses():
    bad = [_h("S.None", "A:uint16:AX"),                              # no such row
           _h("S.Done", "A:uint16:stack+4"),                         # not a hand row
           _h("S.Reg", "A:uint16:"),                                 # no location
           _h("S.Reg", "A:uint16:QX"),                               # not a register
           _h("S.Reg", "A:uint16:AX", source="see the comment"),     # not FILE:line
           _h("S.Reg", "A:uint16:AX;B:uint16:stack+4"),              # mixed
           _h("S.Stk", "A:uint16:stack+6"),                          # gap: not contiguous
           _h("S.Ret", "A:uint16:stack+4"),                          # no distance, no kind
           _h("S.Arg", "A:uint16:stack+4", source="unknown: x"),     # unknown with cells
           _h("S.Arg", "A:uint16:stack+4", returns="uint32:stack+8")]  # result not adjacent
    for h in bad:
        with pytest.raises(ValueError):
            protos.apply_hand(_hand_rows(), h)
    rows = _hand_rows()
    rows[0].basis = "convention"
    with pytest.raises(ValueError):                                  # already filled by (a)
        protos.apply_hand(rows, _h("S.Reg", "A:uint16:AX"))


def test_read_hand_header_and_duplicates(tmp_path):
    p = tmp_path / "h.csv"
    p.write_text(",".join(protos.HAND_HEADER) + "\nS.A,,,,,unknown: x\n")
    assert set(protos.read_hand(p)) == {"S.A"}
    p.write_text(",".join(protos.HAND_HEADER) + "\nS.A,,,,,unknown: x\nS.A,,,,,unknown: y\n")
    with pytest.raises(ValueError):
        protos.read_hand(p)
    p.write_text("name,params\nS.A,\n")
    with pytest.raises(ValueError):
        protos.read_hand(p)


def test_hand_distance_column_and_empty_register_row(tmp_path):
    # the distance column is optional: a file without it, or a row that stops before it,
    # reads as before (distance empty); a row with it may set a fall-through's distance
    p = tmp_path / "h.csv"
    head = ",".join(protos.HAND_HEADER)
    p.write_text(head + "\nS.A,,,,,unknown: x\n")
    assert protos.read_hand(p)["S.A"]["distance"] == ""
    p.write_text(head + ",distance\nS.A,,,,,unknown: x\nS.B,,,,,X.ASM:2,near\n")
    got = protos.read_hand(p)
    assert got["S.A"]["distance"] == "" and got["S.B"]["distance"] == "near"
    for bad in (head + ",distance\nS.B,,,,,X.ASM:2,middle\n",       # not far/near
                head + ",distance\nS.B,,,,,X.ASM:2,near,x\n",        # a cell too many
                head + ",distance\nS.B,,,,X.ASM:2\n",                # a cell too few
                head + "\nS.B,,,,,X.ASM:2,near\n"):                  # no column in the header
        p.write_text(bad)
        with pytest.raises(ValueError):
            protos.read_hand(p)

    def h(name, params="", returns="", flags="", clob="", source="X.ASM:2-4", dist=""):
        return {name: dict(zip(protos.HAND_HEADER_DIST,
                               (name, params, returns, flags, clob, source, dist)))}
    rows = _hand_rows()
    protos.apply_hand(rows, {**h("S.Ret", "P:ptr:stack+4", dist="far"),     # fall-through
                             **h("S.Reg", clob="none", dist="far")})        # nothing in or out
    by = {r.name: r for r in rows}
    assert (by["S.Ret"].kind, by["S.Ret"].distance) == ("pascal_far", "far")
    assert (by["S.Reg"].kind, by["S.Reg"].distance) == ("register", "far")
    assert by["S.Reg"].params == by["S.Reg"].returns == ""
    for bad in (h("S.Arg", "A:uint16:stack+4", dist="near"),   # contradicts its own far
                h("S.Ret", source="unknown: x", dist="far")):   # unknown with a distance
        with pytest.raises(ValueError):
            protos.apply_hand(_hand_rows(), bad)
    # a row whose ENTRY gave pascal_far but whose span has no return: the hand distance
    # must agree with the ENTRY
    def ent():
        return _hand_rows() + [protos.ProtoRow("S.Ent", "pascal_far", distance="",
                                               source="X.ASM:50", reason="exit mismatch")]
    rows = ent()
    protos.apply_hand(rows, h("S.Ent", "A:uint16:stack+4", dist="far"))
    assert rows[-1].distance == "far"
    with pytest.raises(ValueError, match="ENTRY"):
        protos.apply_hand(ent(), h("S.Ent", "A:uint16:stack+4", dist="near"))
    # blank lines are skipped, as csv.DictReader did
    p.write_text(head + ",distance\n\nS.A,,,,,unknown: x\n\n")
    assert set(protos.read_hand(p)) == {"S.A"}

    # an empty register row is a table row only as a hand row with a distance
    def check(dist, kind="hand"):
        t = tmp_path / "t.csv"
        with open(t, "w", newline="") as f:
            w = csv.writer(f, lineterminator="\n")
            w.writerow(protos.PROTO_HEADER)
            w.writerow(["U.X", "register", dist, "", "", "", "", "X.ASM:3", kind, "pending"])
        return protos.read_table(t)
    assert check("near")
    for args in (("",), ("far", "asm_comment")):
        with pytest.raises(ValueError):
            check(*args)


def test_carry_reads_another_release_interface(tmp_path):
    # Synthetic: the release `70` has no OLDU.INT; CARRY points it at `60-1991`'s
    (rel, units), = [protos.CARRY["70"]]
    assert units == ("GRAPH3", "TURBO3")
    own, other = tmp_path / "70", tmp_path / rel
    own.mkdir()
    other.mkdir()
    with pytest.raises(ValueError):
        protos.carry_files("70", own)                       # the carry source is missing
    for u in units:
        (other / f"{u}.INT").write_text(
            f"unit {u};\ninterface\nprocedure Paint(X, Y: Integer);\nimplementation\nend.\n")
    got = protos.carry_files("70", own)
    assert {u: (pre, p.name) for u, (pre, p) in got.items()} == \
        {"GRAPH3": (rel, "GRAPH3.INT"), "TURBO3": (rel, "TURBO3.INT")}
    assert protos.carry_files("60-1991", other) == {}       # not a carrying release
    rtl = tmp_path / "rtl"
    rtl.mkdir()
    src = protos.load_sources("70", own, rtl, tmp_path, got)
    assert src.interfaces["GRAPH3"].carried
    assert src.interfaces["GRAPH3"].file == f"{rel}/GRAPH3.INT"


def test_read_table_hand_states(tmp_path):
    def check(kind, dist, params, returns, src, flags=""):
        p = tmp_path / "t.csv"
        with open(p, "w", newline="") as f:
            w = csv.writer(f, lineterminator="\n")
            w.writerow(protos.PROTO_HEADER)
            w.writerow(["U.X", kind, dist, params, returns, flags, "", src, "hand", "pending"])
        return protos.read_table(p)
    assert check("pascal_far", "far", "A:ptr:stack+4", "ptr(pstr[256]):stack+8", "U.INT:3")
    assert check("register", "", "R1:Real48:DX:BX:AX", "Real48:DX:BX:AX", "F.ASM:29-30;F.ASM:88")
    assert check("unknown", "far", "", "", "unknown: method (U.INT:4)")
    for args in (("pascal_far", "far", "A:var:", "", "U.INT:3"),        # the old placeholder
                 ("pascal_far", "far", "A:ptr:stack+6", "", "U.INT:3"),  # not contiguous
                 ("pascal_far", "far", "", "", "unknown: x"),           # unknown, kind known
                 ("unknown", "", "", "", "U.INT:3"),                    # kind unknown, cited
                 ("unknown", "", "", "", "unknown: x", "ZF"),           # unknown with a cell
                 ("register", "", "AX:uint16:AX", "", "the comment")):  # not FILE:line
        with pytest.raises(ValueError):
            check(*args)


# --- review verdicts (Task 9 step 3) -----------------------------------------------------

def _reviewed_rows():
    return [protos.ProtoRow("U.Placed", "pascal_far", "A:uint16:stack+4", "uint16:AX",
                            source="U.INT:3", source_kind="pas_interface", distance="far"),
            protos.ProtoRow("U.Regs", "register", "AX:uint16:AX", "", "CF", "BX",
                            source="X.ASM:5", source_kind="asm_comment", distance="near"),
            protos.ProtoRow("U.Gone", "unknown", source="unknown: no label",
                            basis="unknown", distance="")]


def _review(tmp_path, lines):
    p = tmp_path / "r.csv"
    p.write_text("name,verdict,reason\n" + "".join(f"{x}\n" for x in lines))
    return protos.read_review(p)


def test_review_confirm_keeps_the_row(tmp_path):
    rows = _reviewed_rows()
    before = protos.row_cells(rows[0])
    counts = protos.apply_review(rows, _review(tmp_path, [
        "U.Placed,confirm,", "U.Regs,confirm,", "U.Gone,unknown-ok,"]))
    assert counts == {"confirm": 2, "unknown-ok": 1, "reject": 0}
    assert protos.row_cells(rows[0])[:-1] == before[:-1]
    assert all(r.reviewer == "controller+review" for r in rows)


def test_review_unknown_ok_keeps_an_unknown_hand_row(tmp_path):
    rows = _reviewed_rows()
    protos.apply_review(rows, _review(tmp_path, [
        "U.Placed,confirm,", "U.Regs,confirm,", "U.Gone,unknown-ok,"]))
    assert rows[2].source == "unknown: no label" and rows[2].kind == "unknown"
    assert rows[2].reviewer == "controller+review"


def test_review_reject_makes_an_unknown_hand_row(tmp_path):
    rows = _reviewed_rows()
    counts = protos.apply_review(rows, _review(tmp_path, [
        "U.Placed,confirm,", "U.Regs,reject,rejected: listed input register is not read",
        "U.Gone,unknown-ok,"]))
    r = rows[1]
    assert counts["reject"] == 1
    assert (r.kind, r.params, r.returns, r.flags_out, r.clobbers) == ("unknown", "", "", "", "")
    assert r.source == "unknown: rejected: listed input register is not read"
    assert r.source_kind == "hand" and r.distance == "near"
    assert r.reviewer == "controller+review"
    col = {h: i for i, h in enumerate(protos.PROTO_HEADER)}
    protos.check_cells(protos.row_cells(r), col)   # a valid unknown row


def test_review_missing_name_raises(tmp_path):
    with pytest.raises(ValueError, match="missing"):
        protos.apply_review(_reviewed_rows(), _review(tmp_path, [
            "U.Placed,confirm,", "U.Gone,unknown-ok,"]))
    with pytest.raises(ValueError, match="not in the table"):
        protos.apply_review(_reviewed_rows(), _review(tmp_path, [
            "U.Placed,confirm,", "U.Regs,confirm,", "U.Gone,unknown-ok,", "U.Extra,confirm,"]))


def test_review_pending_is_read_and_refused(tmp_path):
    # a changed row awaits the controller's verdict: the review file may say so, and the
    # table is refused until it is replaced by a real verdict
    rev = _review(tmp_path, ["U.Placed,pending,", "U.Regs,confirm,", "U.Gone,unknown-ok,"])
    assert rev["U.Placed"] == ("pending", "")
    with pytest.raises(ValueError, match=r"pending \['U.Placed'\] \(1\)"):
        protos.apply_review(_reviewed_rows(), rev)
    assert "pending" not in protos.VERDICTS   # never counted as a verdict


def test_review_duplicate_name_raises(tmp_path):
    with pytest.raises(ValueError, match="twice"):
        _review(tmp_path, ["U.Placed,confirm,", "U.Placed,reject,rejected: x"])


def test_review_unknown_ok_on_a_placed_row_raises(tmp_path):
    with pytest.raises(ValueError, match="unknown-ok"):
        protos.apply_review(_reviewed_rows(), _review(tmp_path, [
            "U.Placed,unknown-ok,", "U.Regs,confirm,", "U.Gone,unknown-ok,"]))


# --- fix round: cell checks, const reals, review confirm ----------------------------------

def _cells(kind="register", params="AX:uint16:AX", returns="", flags="", clob="",
           src="X.ASM:3", sk="asm_comment"):
    col = {h: i for i, h in enumerate(protos.PROTO_HEADER)}
    row = ["U.X", kind, "", params, returns, flags, clob, src, sk, "pending"]
    protos.check_cells(row, col)


def test_check_cells_accepts_the_known_forms():
    _cells(params="R1:Real48:DX:BX:AX;ES_DI:uint32:ES:DI", returns="Real48:DX:BX:AX",
           flags="CF;ZF", clob="CX;SI;DI")
    _cells(params="", flags="ZF", clob="none")
    _cells("pascal_far", "A:ptr(pstr[80]):stack+14;B:ptr(ptr(void)):stack+10;C:uint8[6]:stack+4",
           "Real48:DX:BX:AX", sk="asm_arg")
    _cells("pascal_far", "F:ptr(TextRec):stack+4", "ptr(pstr[256]):stack+8", sk="hand",
           src="U.INT:3")


@pytest.mark.parametrize("kw, match", [
    (dict(params=":uint16:AX"), "no name"),
    (dict(params="A:uint99:AX"), "not a known type"),
    (dict(params="A:ptr(Mystery):AX"), "not a known type"),
    (dict(returns="Thing:AX"), "not a known type"),
    (dict(flags="CF;QF"), "unknown flag"),
    (dict(clob="CX;Foo"), "non-register"),
    (dict(clob="none;CX"), "non-register"),
    (dict(params="A:uint16:stack+4"), "stack location"),
    (dict(params="", returns="ptr:stack+4"), "stack location"),
    (dict(params=""), "no param, result or flag"),
    (dict(kind="pascal_far", params="A:uint16:AX", sk="asm_arg"), "not on the stack"),
])
def test_check_cells_refuses(kw, match):
    with pytest.raises(ValueError, match=match):
        _cells(**kw)


def test_apply_hand_bad_type_is_a_value_error():
    for h in (_h("S.Reg", "A:uint99:AX"), _h("S.Stk", "A:uint99:stack+4"),
              _h("S.Reg", "A:uint16:AX", flags="QF"), _h("S.Reg", "A:uint16:AX", clob="Foo")):
        with pytest.raises(ValueError, match="S\\.(Reg|Stk): "):
            protos.apply_hand(_hand_rows(), h)


def test_cli_bad_hand_type_exits_1(tmp_path):
    lf = tmp_path / "l.tsv"
    lf.write_text("FIDFUNC\tTurbo Pascal:7.0 (1992):real-mode\tSystem.Foo\t1\t2\n")
    idir, rtl = tmp_path / "int", tmp_path / "rtl"
    idir.mkdir()
    rtl.mkdir()
    (idir / "DOS.INT").write_text(_DOS)
    (rtl / "SE.ASM").write_text(_SE)
    carry = tmp_path / protos.CARRY["70"][0]       # 7.0 carries interface text from here
    carry.mkdir()
    for u in protos.CARRY["70"][1]:
        (carry / f"{u}.INT").write_text(f"unit {u};\ninterface\nimplementation\nend.\n")
    hand = tmp_path / "h.csv"
    hand.write_text(",".join(protos.HAND_HEADER) + "\nSystem.Foo,A:uint99:AX,,,,X.ASM:3\n")
    r = subprocess.run([sys.executable, str(ROOT / "scripts/tpprotos"), "table", "--slug", "70",
                        "--listfid", str(lf), "--int-dir", str(idir), "--rtl", str(rtl),
                        "--inputs", str(tmp_path), "--hand", str(hand),
                        "--out", str(tmp_path / "p.csv"), "--structs", str(tmp_path / "s.csv")],
                       capture_output=True, text=True)
    assert r.returncode == 1 and "uint99" in r.stderr and "Traceback" not in r.stderr, r.stderr
    assert not (tmp_path / "p.csv").exists()


def test_const_floating_point_param_is_unknown():
    for t in ("Real", "Single", "Double", "Extended", "Comp"):
        d = _decl(f"procedure P(const X: {t}; var F);")
        assert protos.convention_layout(d, True) == ("", "", "const floating-point param"), t
        assert protos.layout_reason(_decl(f"procedure P(const X: {t});"), True) == (
            None, "const floating-point param"), t


def test_review_confirm_on_an_unknown_row_raises(tmp_path):
    with pytest.raises(ValueError, match="confirm on an unknown"):
        protos.apply_review(_reviewed_rows(), _review(tmp_path, [
            "U.Placed,confirm,", "U.Regs,confirm,", "U.Gone,confirm,"]))


def test_review_message_has_no_doubled_prefix(tmp_path):
    with pytest.raises(ValueError) as e:
        protos.apply_review(_reviewed_rows(), _review(tmp_path, ["U.Placed,confirm,"]))
    assert not str(e.value).startswith("review:")


# --- real trees --------------------------------------------------------------------------

def _dos(slug: str) -> list[Path]:
    d = TP / slug
    return [p for p in d.glob("DOS.*") if p.suffix.upper() in (".INT", ".DOC")] \
        if d.is_dir() else []


def _rtl(slug: str) -> Path:
    return RTL01 if slug == "701" else RTL00


def _slugs(have) -> list:
    return [pytest.param(s, marks=pytest.mark.skipif(not have(s), reason="Borland input absent"))
            for s in SLUGS]


@pytest.mark.parametrize("slug", _slugs(lambda s: (_rtl(s) / "SE.ASM").exists() and _dos(s)))
def test_filerec_offsets_match_se_asm(slug):
    se = _rtl(slug) / "SE.ASM"
    dos = _dos(slug)
    rows = protos.structs(se.read_bytes().decode("latin-1"), dos[0].read_bytes().decode("latin-1"))
    d = {(s, f): o for s, f, o, _ in rows}
    assert d[("FileRec", "Handle")] == 0 and d[("FileRec", "Name")] == 48
    assert d[("TextRec", "Buffer")] == 128


@pytest.mark.parametrize("slug", _slugs(
    lambda s: LISTFID.exists() and _rtl(s).is_dir() and (TP / s).is_dir()))
def test_real_table_one_row_per_name(slug):
    names = protos.listfid_names(LISTFID, slug)
    src = protos.load_sources(slug, TP / slug, _rtl(slug), ROOT / "inputs")
    hand = protos.read_hand(ROOT / f"inputs/proto-hand-{slug}.csv")
    rows = protos.rows_for(slug, names, src, hand)
    assert [r.name for r in rows] == sorted(set(names))
    col = {h: i for i, h in enumerate(protos.PROTO_HEADER)}
    for r in rows:
        assert r.kind in protos.KINDS
        if r.source_kind != "hand":
            assert r.source and r.kind != "unknown"
        else:   # every hand row is filled by (a) or (b), or unknown (c)
            assert r.basis in ("convention", "source", "unknown")
        protos.check_cells(protos.row_cells(r), col)


# --- gdt-spec (Task 10) ------------------------------------------------------------------

R = protos.REVIEWED
R6 = ROOT / "dist" / "r6"


def _table(path: Path, rows: list[list[str]]) -> Path:
    with open(path, "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(protos.PROTO_HEADER)
        w.writerows(rows)
    return path


def _structs_csv(path: Path) -> Path:
    with open(path, "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(protos.STRUCT_HEADER)
        w.writerows([["FileRec", "Handle", 0, 2], ["FileRec", "Name", 2, 80],
                     ["TextRec", "Handle", 0, 2], ["TextRec", "BufPtr", 2, 4],
                     ["TextRec", "Buffer", 6, 128], ["Real48", "", 0, 6]])
    return path


def _sha_of(rows: list[list[str]], name: str) -> str:
    c = {h: i for i, h in enumerate(protos.PROTO_HEADER)}
    r = next(r for r in rows if r[0] == name)
    return protos.row_sha(r[c["params"]], r[c["returns"]], r[c["distance"]], r[c["kind"]])


def _validation(path: Path, rows: list[tuple[str, str, str]], table=None) -> Path:
    """(slug, name, status) rows; row_sha from `table` (default GDT_ROWS), or 64 zeros for a
    name not in it."""
    table = GDT_ROWS if table is None else table
    names = {r[0] for r in table}
    with open(path, "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(protos.VALIDATION_HEADER)
        w.writerows([(s, n, st, _sha_of(table, n) if n in names else "0" * 64)
                     for s, n, st in rows])
    return path


# every row cell-valid; the names say what gdt-spec must do with them
GDT_ROWS = [
    ["U.Far1", "pascal_far", "far", "A:uint16:stack+8;B:ptr(pstr[256]):stack+4", "int16:AX",
     "", "", "U.PAS:10", "pas_interface", R],
    ["U.StrRes", "pascal_far", "far", "S:uint8[8]:stack+8;P:ptr(ptr(void)):stack+4",
     "ptr(pstr[80]):stack+16", "", "", "A.ASM:3;A.ASM:9", "hand", R],
    ["U.Near1", "pascal_near", "near", "X:Real48:stack+2", "", "", "", "U.PAS:12",
     "pas_interface", R],
    ["U.RealRes", "pascal_far", "far", "X:uint16:stack+4", "Real48:DX:BX:AX", "", "",
     "U.PAS:17", "pas_interface", R],
    ["U.NoDist", "pascal_far", "", "X:uint16:stack+4", "", "", "", "U.PAS:13", "hand", R],
    ["U.Failed", "pascal_far", "far", "", "", "", "", "U.PAS:14", "pas_interface", R],
    ["U.NotValidated", "pascal_far", "far", "", "", "", "", "U.PAS:15", "pas_interface", R],
    ["U.Reg", "register", "far", "AX:uint16:AX", "", "", "", "A.ASM:20", "asm_comment", R],
    ["U.Pending", "pascal_far", "far", "", "", "", "", "U.PAS:16", "pas_interface", "pending"],
    ["U.Unk", "unknown", "far", "", "", "", "", "unknown: no source", "hand", R],
]
GDT_PASS = [("70", n, "pass") for n in
            ("U.Far1", "U.StrRes", "U.Near1", "U.RealRes", "U.NoDist", "U.Reg",
             "U.Pending")] + [("70", "U.Failed", "fail"), ("701", "U.NotValidated", "pass")]


def _fidbs(tmp_path: Path, slug: str = "70", sub: str = "r6") -> list[Path]:
    d = tmp_path / sub
    d.mkdir(exist_ok=True)
    out = []
    for name, body in (("turbo-pascal-real-mode.fidb", b"combined"),
                       (protos.SLUG_FIDB_FAMILY[slug], b"family")):
        (d / name).write_bytes(body)
        out.append(d / name)
    return out


def _spec(tmp_path: Path, rows=GDT_ROWS, passed=GDT_PASS) -> dict:
    t = protos.read_table(_table(tmp_path / "p.csv", rows))
    s = protos.read_structs(_structs_csv(tmp_path / "s.csv"))
    v = protos.read_validation(_validation(tmp_path / "v.csv", passed, rows), "70")
    return protos.gdt_spec("70", t, s, v, _fidbs(tmp_path), tmp_path / "r6")


def test_gdt_spec_reverses_params_and_filters_unvalidated(tmp_path):
    spec = _spec(tmp_path)
    assert spec["version"] == "7.0 (1992)" and spec["category"] == "/TP-RTL/7.0 (1992)"
    fns = {f["fid_name"]: f for f in spec["functions"]}
    assert sorted(fns) == ["U.Far1", "U.Near1", "U.StrRes"]
    assert spec["skipped"] == {"unvalidated": 2, "unreviewed": 1, "not_pascal": 2,
                               "no_distance": 1, "return_not_expressible": 1,
                               "storage_not_expressible": 0, "base_name_not_unique": 0}
    f = fns["U.Far1"]
    assert (f["unit"], f["name"], f["convention"]) == ("U", "Far1", "__stdcall16far")
    # C order: the lowest stack offset first (Pascal's last parameter)
    assert [(p["name"], p["type"], p["offset"], p["size"]) for p in f["params"]] == [
        ("B", "ptr(pstr[256])", 4, 4), ("A", "uint16", 8, 2)]
    assert f["returns"] == "int16"
    assert f["comment"] == ("Parameters in C order (reversed from Pascal order). "
                            "Source: U.PAS:10.")
    n = fns["U.Near1"]
    assert n["convention"] == "__stdcall16near" and n["returns"] == ""
    assert n["params"] == [{"name": "X", "type": "Real48", "offset": 2, "size": 6}]
    # a string result: the caller's pointer is the last C param (the highest offset)
    s = fns["U.StrRes"]
    assert [(p["name"], p["type"], p["offset"], p["size"]) for p in s["params"]] == [
        ("P", "ptr(ptr(void))", 4, 4), ("S", "uint8[8]", 8, 8),
        ("__result", "ptr(pstr[80])", 16, 4)]
    # the result pointer is a parameter, not a return: nothing says DX:AX also holds it
    assert s["returns"] == ""
    assert s["comment"] == ("Parameters in C order (reversed from Pascal order). "
                            "Source: A.ASM:3;A.ASM:9. Result pointer is pushed by the caller "
                            "and not popped by the callee.")
    # one named string type per N used; structures from the structs CSV
    assert spec["pstrings"] == [80, 256]
    st = {x["name"]: x for x in spec["structures"]}
    assert sorted(st) == ["FileRec", "Real48", "TextRec"]
    assert st["TextRec"]["size"] == 134 and st["Real48"] == {"name": "Real48", "size": 6,
                                                             "fields": []}


def test_gdt_spec_skips_a_real48_result(tmp_path):
    """DX:BX:AX is no output of __stdcall16far: Ghidra would add a hidden return pointer
    and shift the parameters, so the row stays out (Task 11's sidecar carries it)."""
    spec = _spec(tmp_path, GDT_ROWS[3:4], [("70", "U.RealRes", "pass")])
    assert spec["functions"] == [] and spec["skipped"]["return_not_expressible"] == 1


MISALIGNED = [
    # a far pointer at +6 after a word: Ghidra puts it at +8
    ["U.PtrAt6", "pascal_far", "far", "P:ptr:stack+6;W:uint16:stack+4", "", "", "",
     "U.PAS:20", "pas_interface", R],
    # a string result at +14 after a 6-byte array: Ghidra puts __result at +16
    ["U.StrRes6", "pascal_far", "far", "S:uint8[6]:stack+8;P:ptr(ptr(void)):stack+4",
     "ptr(pstr[80]):stack+14", "", "", "A.ASM:3;A.ASM:9", "hand", R],
]


def test_gdt_spec_skips_storage_ghidra_would_move(tmp_path):
    spec = _spec(tmp_path, MISALIGNED, [("70", r[0], "pass") for r in MISALIGNED])
    assert spec["functions"] == [] and spec["skipped"]["storage_not_expressible"] == 2


def test_ghidra_stack_offsets_model():
    def p(*ts):
        return [{"type": t, "size": protos.type_bytes(t)} for t in ts]
    assert protos.ghidra_stack_offsets(p("uint16", "ptr"), "far") == [4, 8]
    assert protos.ghidra_stack_offsets(p("ptr", "uint16", "int32"), "far") == [4, 8, 12]
    assert protos.ghidra_stack_offsets(p("uint8", "uint16"), "far") == [4, 6]
    # byte arrays and the opaque Real48 stay 2-aligned
    assert protos.ghidra_stack_offsets(p("uint16", "uint8[6]", "uint16"), "far") == [4, 6, 12]
    assert protos.ghidra_stack_offsets(p("Real48", "Real48"), "near") == [2, 8]
    # alignment counts from the pentry base (+2 near), not from the absolute offset
    assert protos.ghidra_stack_offsets(p("ptr"), "near") == [2]
    assert protos.ghidra_stack_offsets(p("uint16", "ptr"), "near") == [2, 6]
    assert protos.ghidra_stack_offsets(p("ptr", "uint16", "ptr"), "near") == [2, 6, 10]
    # scalars over 4 bytes are not modelled
    assert protos.ghidra_stack_offsets(p("float64"), "far") is None


def test_gdt_spec_near_alignment_counts_from_the_base(tmp_path):
    rows = [["U.NearPtr", "pascal_near", "near", "P:ptr:stack+2", "", "", "", "U.PAS:30",
             "pas_interface", R],
            ["U.NearWordPtr", "pascal_near", "near", "P:ptr:stack+2;W:uint16:stack+6", "", "",
             "", "U.PAS:31", "pas_interface", R],
            ["U.NearPtrAt4", "pascal_near", "near", "W:uint16:stack+4;P:ptr:stack+2", "", "",
             "", "U.PAS:32", "pas_interface", R],
            ["U.Fp", "pascal_far", "far", "D:float64:stack+4", "", "", "", "U.PAS:33",
             "pas_interface", R]]
    rows[1][3] = "W:uint16:stack+6;P:ptr:stack+2"   # Pascal order: first declared highest
    rows[2][3] = "P:ptr:stack+4;W:uint16:stack+2"   # word@+2 then ptr@+4: Ghidra gives +6
    spec = _spec(tmp_path, rows, [("70", r[0], "pass") for r in rows])
    assert sorted(f["fid_name"] for f in spec["functions"]) == ["U.NearPtr", "U.NearWordPtr"]
    assert spec["skipped"]["storage_not_expressible"] == 2   # U.NearPtrAt4, U.Fp


def test_gdt_spec_records_fidb_sha256(tmp_path):
    import hashlib
    spec = _spec(tmp_path)
    assert spec["fidbs"] == [
        {"file": "turbo-pascal-real-mode.fidb", "sha256": hashlib.sha256(b"combined").hexdigest()},
        {"file": "turbo-pascal-7-real-mode.fidb", "sha256": hashlib.sha256(b"family").hexdigest()}]
    assert spec["pairing"] == ("Pairs with FidDb turbo-pascal-real-mode.fidb sha256 "
                               f"{hashlib.sha256(b'combined').hexdigest()}; FidDb "
                               "turbo-pascal-7-real-mode.fidb sha256 "
                               f"{hashlib.sha256(b'family').hexdigest()}.")


def test_gdt_spec_refuses_wrong_fidb_pairing(tmp_path):
    t = protos.read_table(_table(tmp_path / "p.csv", GDT_ROWS))
    s = protos.read_structs(_structs_csv(tmp_path / "s.csv"))
    d = tmp_path / "r6"
    with pytest.raises(ValueError, match="pair"):
        protos.gdt_spec("70", t, s, {}, _fidbs(tmp_path, "55"), d)
    with pytest.raises(ValueError, match="pair"):
        protos.gdt_spec("70", t, s, {}, _fidbs(tmp_path)[:1], d)
    # both files must sit in the allowed directory, and in the same one
    other = _fidbs(tmp_path, sub="elsewhere")
    with pytest.raises(ValueError, match="must both sit in"):
        protos.gdt_spec("70", t, s, {}, other, d)
    with pytest.raises(ValueError, match="must both sit in"):
        protos.gdt_spec("70", t, s, {}, [_fidbs(tmp_path)[0], other[1]], d)
    # a symlink named like the combined file, pointing at the family file in the allowed
    # directory: judged by what it resolves to
    real = _fidbs(tmp_path)
    link = tmp_path / "links" / protos.COMBINED_FIDB
    link.parent.mkdir()
    link.symlink_to(real[1])
    with pytest.raises(ValueError, match="same file"):
        protos.gdt_spec("70", t, s, {}, [link, real[1]], d)


def test_gdt_spec_refuses_stale_or_unknown_validation_rows(tmp_path):
    t = protos.read_table(_table(tmp_path / "p.csv", GDT_ROWS))
    s = protos.read_structs(_structs_csv(tmp_path / "s.csv"))
    f, d = _fidbs(tmp_path), tmp_path / "r6"
    ok = _sha_of(GDT_ROWS, "U.Far1")
    assert protos.gdt_spec("70", t, s, {"U.Far1": ("pass", ok)}, f, d)["functions"]
    with pytest.raises(ValueError, match="stale"):
        protos.gdt_spec("70", t, s, {"U.Far1": ("pass", "0" * 64)}, f, d)
    with pytest.raises(ValueError, match="stale"):   # a fail row is checked too
        protos.gdt_spec("70", t, s, {"U.Far1": ("fail", "0" * 64)}, f, d)
    with pytest.raises(ValueError, match="not in the 70 table"):
        protos.gdt_spec("70", t, s, {"U.Gone": ("pass", ok)}, f, d)


def test_row_sha_digest():
    import hashlib
    assert protos.row_sha("A:uint16:stack+4", "int16:AX", "far", "pascal_far") == \
        hashlib.sha256(b"A:uint16:stack+4|int16:AX|far|pascal_far").hexdigest()


def test_gdt_spec_offsets_must_increase_in_c_order(tmp_path):
    rows = [["U.Dup", "pascal_far", "far", "A:uint16:stack+4", "ptr(pstr[256]):stack+4", "",
             "", "U.PAS:1", "hand", R]]
    # check_cells already refuses such a row, so feed gdt_spec past read_table
    v = {"U.Dup": ("pass", _sha_of(rows, "U.Dup"))}
    with pytest.raises(ValueError, match="increase"):
        protos.gdt_spec("70", rows, [], v, _fidbs(tmp_path), tmp_path / "r6")


def test_check_cells_refuses_a_non_pointer_stack_result():
    col = {h: i for i, h in enumerate(protos.PROTO_HEADER)}
    row = ["System.GetParStr", "pascal_far", "far", "Index:uint16:stack+4", "uint32:stack+6",
           "", "", "PARS.ASM:35-36;PARS.ASM:73", "hand", R]
    with pytest.raises(ValueError, match="pointer"):
        protos.check_cells(row, col)
    row[4] = "ptr(pstr[256]):stack+6"
    protos.check_cells(row, col)


def test_read_validation_absent_file_is_an_error_empty_passes_nothing(tmp_path):
    with pytest.raises(ValueError, match="no validation file"):
        protos.read_validation(tmp_path / "none.csv", "70")
    (tmp_path / "empty.csv").write_text("")
    assert protos.read_validation(tmp_path / "empty.csv", "70") == {}
    (tmp_path / "head.csv").write_text(",".join(protos.VALIDATION_HEADER) + "\n")
    assert protos.read_validation(tmp_path / "head.csv", "70") == {}
    v = _validation(tmp_path / "v.csv", [("70", "U.Far1", "pass"), ("70", "U.Near1", "fail"),
                                          ("701", "U.StrRes", "pass")])
    assert protos.read_validation(v, "70") == {
        "U.Far1": ("pass", _sha_of(GDT_ROWS, "U.Far1")),
        "U.Near1": ("fail", _sha_of(GDT_ROWS, "U.Near1"))}
    bad = tmp_path / "bad.csv"
    bad.write_text("slug,name,status\n70,U.A,pass\n")
    with pytest.raises(ValueError, match="header"):
        protos.read_validation(bad, "70")
    dup = _validation(tmp_path / "d.csv", [("70", "U.A", "pass"), ("70", "U.A", "fail")])
    with pytest.raises(ValueError, match="twice"):
        protos.read_validation(dup, "70")
    odd = _validation(tmp_path / "o.csv", [("70", "U.A", "ok")])
    with pytest.raises(ValueError, match="status"):
        protos.read_validation(odd, "70")
    upper = tmp_path / "u.csv"
    upper.write_text("slug,name,status,row_sha\n70,U.A,pass," + "A" * 64 + "\n")
    with pytest.raises(ValueError, match="lower-case hex"):
        protos.read_validation(upper, "70")


def _gdt_cli(tmp_path: Path, out: Path, fidbs: list[Path]):
    _table(tmp_path / "p.csv", GDT_ROWS)
    _structs_csv(tmp_path / "s.csv")
    _validation(tmp_path / "v.csv", GDT_PASS)
    cmd = [sys.executable, str(ROOT / "scripts/tpprotos"), "gdt-spec", "--slug", "70",
           "--table", str(tmp_path / "p.csv"), "--structs", str(tmp_path / "s.csv"),
           "--validation", str(tmp_path / "v.csv"), "--out", str(out)]
    for f in fidbs:
        cmd += ["--fidb", str(f)]
    return subprocess.run(cmd, capture_output=True, text=True)


R6_FIDBS = [R6 / protos.COMBINED_FIDB, R6 / protos.SLUG_FIDB_FAMILY["70"]]


@pytest.mark.skipif(not all(f.exists() for f in R6_FIDBS), reason="dist/r6 FidDbs absent")
def test_gdt_spec_cli_writes_json_and_refuses_existing_out(tmp_path):
    out = tmp_path / "spec.json"
    r = _gdt_cli(tmp_path, out, R6_FIDBS)   # read only, for their sha256
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip().splitlines()[-1] == (
        "GDTSPEC 70: functions=3 structures=3 skipped unvalidated=2 unreviewed=1 "
        "not_pascal=2 no_distance=1 return_not_expressible=1 storage_not_expressible=0 "
        "base_name_not_unique=0")
    got = json.loads(out.read_text())
    assert [f["file"] for f in got["fidbs"]] == [p.name for p in R6_FIDBS]
    assert got["functions"] == _spec(tmp_path)["functions"]
    r = _gdt_cli(tmp_path, out, R6_FIDBS)
    assert r.returncode == 3 and "exists" in r.stderr


R7 = ROOT / "dist" / "r7"
R7_FIDBS = [R7 / protos.COMBINED_FIDB, R7 / protos.SLUG_FIDB_FAMILY["70"]]


R8 = ROOT / "dist" / "r8"
R8_FIDBS = [R8 / protos.COMBINED_FIDB, R8 / protos.SLUG_FIDB_FAMILY["70"]]
R9 = ROOT / "dist" / "r9"
R9_FIDBS = [R9 / protos.COMBINED_FIDB, R9 / protos.SLUG_FIDB_FAMILY["70"]]
R10 = ROOT / "dist" / "r10"


def test_gdt_spec_cli_refuses_fidb_outside_r6_r7_r8(tmp_path):
    # top level and r5, a scratch pair, and pairs split between r6/r7 and r7/r8: all refused
    # before any FidDb is read
    mixed = [R6 / protos.COMBINED_FIDB, R7 / protos.SLUG_FIDB_FAMILY["70"]]
    mixed78 = [R7 / protos.COMBINED_FIDB, R8 / protos.SLUG_FIDB_FAMILY["70"]]
    for bad in ([ROOT / "dist" / "turbo-pascal-real-mode.fidb",
                 ROOT / "dist" / "r5" / "turbo-pascal-7-real-mode.fidb"], _fidbs(tmp_path),
                mixed, mixed78):
        r = _gdt_cli(tmp_path, tmp_path / "spec.json", bad)
        assert r.returncode == 1 and "one of dist/r6, dist/r7, dist/r8, dist/r9, dist/r10" in r.stderr, r.stderr
        assert not (tmp_path / "spec.json").exists()


@pytest.mark.skipif(not all(f.exists() for f in R7_FIDBS), reason="dist/r7 FidDbs absent")
def test_gdt_spec_cli_pairs_with_dist_r7(tmp_path):
    import hashlib
    out = tmp_path / "spec.json"
    r = _gdt_cli(tmp_path, out, R7_FIDBS)   # read only, for their sha256
    assert r.returncode == 0, r.stderr
    got = json.loads(out.read_text())
    assert got["fidbs"] == [{"file": p.name, "sha256": hashlib.sha256(p.read_bytes()).hexdigest()}
                            for p in R7_FIDBS]


@pytest.mark.skipif(not all(f.exists() for f in R8_FIDBS), reason="dist/r8 FidDbs absent")
def test_gdt_spec_cli_pairs_with_dist_r8(tmp_path):
    out = tmp_path / "spec.json"
    r = _gdt_cli(tmp_path, out, R8_FIDBS)   # read only, for their sha256
    assert r.returncode == 0, r.stderr
    assert [f["file"] for f in json.loads(out.read_text())["fidbs"]] == [p.name for p in R8_FIDBS]


@pytest.mark.skipif(not all(f.exists() for f in R9_FIDBS), reason="dist/r9 FidDbs absent")
def test_gdt_spec_cli_pairs_with_dist_r9(tmp_path):
    # r9 became an earlier generation with r10 (TP 5.0 round): its FidDbs still pair
    out = tmp_path / "spec.json"
    r = _gdt_cli(tmp_path, out, R9_FIDBS)   # read only, for their sha256
    assert r.returncode == 0, r.stderr
    assert [f["file"] for f in json.loads(out.read_text())["fidbs"]] == [p.name for p in R9_FIDBS]


def test_gdt_spec_cli_refuses_out_in_dist_outside_r10(tmp_path):
    # dist/r6..r9 are read (their FidDbs pair) but never written, like dist/ and r5
    for cli in (_gdt_cli, _sidecar_cli):
        for out in (ROOT / "dist" / "gdt-spec-test.json",
                    ROOT / "dist" / "r5" / "gdt-spec-test.json",
                    ROOT / "dist" / "r6" / "gdt-spec-test.json",
                    ROOT / "dist" / "r7" / "gdt-spec-test.json",
                    ROOT / "dist" / "r8" / "gdt-spec-test.json",
                    ROOT / "dist" / "r9" / "gdt-spec-test.json"):
            assert not out.exists()
            r = cli(tmp_path, out, _fidbs(tmp_path))
            assert r.returncode == 1 and "outside dist/r10" in r.stderr, r.stderr
            assert not out.exists()


def test_cli_out_in_dist_r10_passes_the_dist_rule(tmp_path):
    # a new dist/r10 path passes the directory rule (the run then stops at the scratch FidDb
    # pairing, before anything is written); an existing dist/r9, r8, r7 or r6 file is refused
    # by the directory rule first
    out = R10 / "dist-rule-test.json"
    assert not out.exists()
    for cli in (_gdt_cli, _sidecar_cli):
        r = cli(tmp_path, out, _fidbs(tmp_path))
        assert r.returncode == 1 and "outside dist/r10" not in r.stderr, r.stderr
        assert "one of dist/r6" in r.stderr, r.stderr
        assert not out.exists()
        for old in (R9, R8, R7, R6):
            r = cli(tmp_path, old / protos.COMBINED_FIDB, _fidbs(tmp_path))
            assert r.returncode == 1 and "outside dist/r10" in r.stderr, r.stderr


# --- the prototype sidecar (Task 11) -----------------------------------------------------

R48 = "R1:Real48:DX:BX:AX"
SC_ROWS = GDT_ROWS + MISALIGNED + [
    # real names: their reviewed unaffected extras apply (protos.REVIEWED_UNAFFECTED)
    ["System.RSqrt", "register", "far", R48, "Real48:DX:BX:AX", "", "CX;SI;DI", "A.ASM:30",
     "asm_comment", R],
    ["System.RSin", "register", "far", R48, "Real48:DX:BX:AX", "", "CX;SI;DI", "A.ASM:31",
     "asm_comment", R],
    # R1 -> R1 but near: not tp_real48 (a far pattern), and alone
    ["U.RNear", "register", "near", R48, "Real48:DX:BX:AX", "", "", "A.ASM:32",
     "asm_comment", R],
    ["U.Add", "register", "near", R48 + ";R2:Real48:DI:SI:CX", "Real48:DX:BX:AX", "CF",
     "CX;SI;DI", "A.ASM:33", "asm_comment", R],
    # no distance: never a convention member
    ["U.Mul", "register", "", R48 + ";R2:Real48:DI:SI:CX", "Real48:DX:BX:AX", "CF", "",
     "A.ASM:34", "asm_comment", R],
    # three near AL rows: a convention; their clobbers disagree, so none is carried
    ["Crt.WriteChar", "register", "near", "AL:uint8:AL", "", "", "AX", "A.ASM:40",
     "asm_comment", R],
    ["System.PrintChar", "register", "near", "C:uint8:AL", "", "", "AX", "A.ASM:41",
     "asm_comment", R],
    ["System.PrintDec", "register", "near", "AL:uint8:AL", "", "", "", "A.ASM:42",
     "asm_comment", R],
    # three far rows with a two-register join in and out
    *[[f"U.L{i}", "register", "far", "DX_AX:uint32:DX:AX;CX:uint16:CX", "uint32:DX:AX", "",
       "", f"A.ASM:5{i}", "asm_comment", R] for i in (1, 2, 3)],
]
SC_PASS = [("70", r[0], "pass") for r in SC_ROWS
           if r[0] not in ("U.Failed", "U.NotValidated", "U.Unk")] + [
    ("70", "U.Failed", "fail"), ("701", "U.NotValidated", "pass")]


def _sidecar(tmp_path: Path, rows=SC_ROWS, passed=SC_PASS, relations=None) -> dict:
    t = protos.read_table(_table(tmp_path / "p.csv", rows))
    s = protos.read_structs(_structs_csv(tmp_path / "s.csv"))
    v = protos.read_validation(_validation(tmp_path / "v.csv", passed, rows), "70")
    return protos.sidecar("70", t, s, v, _fidbs(tmp_path), tmp_path / "r6", "ab" * 32,
                          relations)


def test_sidecar_storage_pascal_order(tmp_path):
    sc = _sidecar(tmp_path)
    fns = {f["name"]: f for f in sc["functions"]}
    f = fns["U.Far1"]
    # Pascal order (the table's), each parameter at its exact entry offset
    assert f["params"] == [
        {"name": "A", "type": "uint16", "size": 2, "storage": {"stack": 8}},
        {"name": "B", "type": "ptr(pstr[256])", "size": 4, "storage": {"stack": 4}}]
    assert f["returns"] == {"type": "int16", "size": 2, "storage": {"registers": ["AX"]}}
    assert (f["kind"], f["distance"], f["convention"], f["purge"]) == (
        "pascal_far", "far", "__stdcall16far", 6)
    assert f["source"] == "U.PAS:10" and f["row_sha"] == _sha_of(SC_ROWS, "U.Far1")
    # a string result: `__result` first in Pascal order (pushed before the first parameter),
    # at its own slot, a void return, and not counted in the purge (the caller pops it)
    s = fns["U.StrRes"]
    assert [(p["name"], p["storage"]) for p in s["params"]] == [
        ("__result", {"stack": 16}), ("S", {"stack": 8}), ("P", {"stack": 4})]
    assert s["params"][0]["type"] == "ptr(pstr[80])" and s["returns"] is None
    assert s["purge"] == 12
    # rows the .gdt cannot hold are here, with exact storage
    assert fns["U.PtrAt6"]["params"][0] == {"name": "P", "type": "ptr", "size": 4,
                                            "storage": {"stack": 6}}
    assert fns["U.RealRes"]["returns"] == {"type": "Real48", "size": 6,
                                           "storage": {"registers": ["DX", "BX", "AX"]}}
    # registers in the table's order (most significant first); no purge on a register row
    a = fns["U.Add"]
    assert [p["storage"] for p in a["params"]] == [{"registers": ["DX", "BX", "AX"]},
                                                   {"registers": ["DI", "SI", "CX"]}]
    assert (a["purge"], a["flags_out"], a["clobbers"]) == (None, ["CF"], ["CX", "SI", "DI"])
    # no distance: no purge, and the function keeps its own convention (None)
    assert (fns["U.NoDist"]["purge"], fns["U.NoDist"]["convention"]) == (None, None)
    n = fns["U.Near1"]
    assert (n["convention"], n["purge"]) == ("__stdcall16near", 6)
    # a pascal row whose stack offsets do not fall in Pascal order is refused
    bad = [["U.Rev", "pascal_far", "far", "W:uint16:stack+4;P:ptr:stack+6", "", "", "",
            "U.PAS:9", "pas_interface", R]]
    with pytest.raises(ValueError, match="Pascal order"):
        _sidecar(tmp_path, bad, [("70", "U.Rev", "pass")])
    # a location kind the row kind does not allow is a ValueError, not a KeyError (rows that
    # bypass read_table's cell checks)
    for row, why in ((["U.RegStk", "register", "far", "A:uint16:stack+4", "", "", "",
                       "A.ASM:1", "asm_comment", R], "registers"),
                     (["U.PasReg", "pascal_far", "far", "A:uint16:AX", "", "", "", "U.PAS:1",
                       "pas_interface", R], "stack")):
        v = {row[0]: ("pass", _sha_of([row], row[0]))}
        with pytest.raises(ValueError, match=why):
            protos.sidecar("70", [row], [], v, _fidbs(tmp_path), tmp_path / "r6", "ab" * 32)


def _pentries(proto, tag):
    out = []
    for pe in proto.find(tag).findall("pentry"):
        reg, join = pe.find("register"), pe.find("addr")
        regs = [reg.get("name")] if reg is not None else [
            join.get(f"piece{i}") for i in range(1, 4) if join.get(f"piece{i}")]
        out.append((regs, pe.get("minsize"), pe.get("maxsize")))
    return out


def test_sidecar_join_pentries_follow_single_pieces(tmp_path):
    import xml.etree.ElementTree as ET
    sc = _sidecar(tmp_path)
    conv = {c["name"]: c for c in sc["conventions"]}
    assert sorted(conv) == ["tp_al_near", "tp_dxax_cx_to_dxax_far", "tp_real48", "tp_reg_far",
                            "tp_reg_near"]
    assert conv["tp_real48"]["functions"] == ["System.RSin", "System.RSqrt"]
    assert conv["tp_al_near"]["functions"] == ["Crt.WriteChar", "System.PrintChar",
                                               "System.PrintDec"]
    fns = {f["name"]: f for f in sc["functions"]}
    assert (fns["System.RSqrt"]["convention"], fns["System.RSqrt"]["fallback"]) == (
        "tp_real48", "tp_reg_far")
    assert (fns["System.PrintChar"]["convention"], fns["System.PrintChar"]["fallback"]) == (
        "tp_al_near", "tp_reg_near")
    # a register row with a distance but no pattern convention: the plain one for its
    # distance (never `unknown`); no distance: keep the function's own
    for alone, want in (("U.RNear", "tp_reg_near"), ("U.Add", "tp_reg_near"),
                        ("U.Reg", "tp_reg_far"), ("U.Mul", None)):
        assert (fns[alone]["convention"], fns[alone]["fallback"]) == (want, None), alone
    assert conv["tp_reg_near"]["functions"] == ["U.Add", "U.RNear"]
    base = ["SP", "BP", "SS", "DS", "CS"]
    for d, shift in (("far", "4"), ("near", "2")):
        x = ET.fromstring(conv[f"tp_reg_{d}"]["xml"])
        assert (x.get("name"), x.get("extrapop"), x.get("stackshift")) == (
            f"tp_reg_{d}", "unknown", shift)
        assert _pentries(x, "input") == [] and _pentries(x, "output") == []
        assert [r.get("name") for r in x.find("unaffected")] == base
        assert x.find("killedbycall") is None
    r48 = ET.fromstring(conv["tp_real48"]["xml"])
    assert (r48.tag, r48.get("name"), r48.get("extrapop"), r48.get("stackshift")) == (
        "prototype", "tp_real48", "unknown", "4")
    join = (["DX", "BX", "AX"], "5", "6")
    assert _pentries(r48, "input") == [(["DX"], "1", "2"), (["BX"], "1", "2"),
                                       (["AX"], "1", "2"), join]
    # the output's singles least significant first, as the stock outputs (AX, then DX:AX)
    assert _pentries(r48, "output") == [(["AX"], "1", "2"), (["BX"], "1", "2"),
                                        (["DX"], "1", "2"), join]
    assert r48.find("addr") is None
    assert [r.get("name") for r in r48.find("killedbycall")] == ["CX", "SI", "DI"]
    assert [r.get("name") for r in r48.find("unaffected")] == base + ["ES", "DF"]
    al = ET.fromstring(conv["tp_al_near"]["xml"])
    assert al.get("stackshift") == "2" and _pentries(al, "input") == [(["AL"], "1", "1")]
    assert _pentries(al, "output") == [] and al.find("killedbycall") is None
    assert [r.get("name") for r in al.find("unaffected")] == base + ["BX", "SI", "DI", "ES"]
    two = ET.fromstring(conv["tp_dxax_cx_to_dxax_far"]["xml"])
    assert _pentries(two, "input") == [(["DX"], "1", "2"), (["AX"], "1", "2"),
                                       (["DX", "AX"], "3", "4"), (["CX"], "1", "2")]
    # a pattern with no reviewed extras: the base list only
    assert [r.get("name") for r in two.find("unaffected")] == base
    # every join, in every list, comes after a single-register entry for each of its pieces
    for c in sc["conventions"]:
        x = ET.fromstring(c["xml"])
        for tag in ("input", "output"):
            seen = set()
            for regs, _, _ in _pentries(x, tag):
                if len(regs) > 1:
                    assert set(regs) <= seen, (c["name"], tag, regs)
                seen |= set(regs) if len(regs) == 1 else set()


def test_sidecar_unaffected_extras_need_every_member_reviewed(tmp_path):
    import xml.etree.ElementTree as ET
    rows = [r for r in SC_ROWS if r[0] in ("System.RSqrt",)] + [
        ["U.RNew", "register", "far", R48, "Real48:DX:BX:AX", "", "CX;SI;DI", "A.ASM:70",
         "asm_comment", R]]
    sc = _sidecar(tmp_path, rows, [("70", r[0], "pass") for r in rows])
    x = ET.fromstring(next(c for c in sc["conventions"] if c["name"] == "tp_real48")["xml"])
    assert [r.get("name") for r in x.find("unaffected")] == ["SP", "BP", "SS", "DS", "CS"]
    # and a register a member writes is never claimed unaffected
    xml = protos.convention_xml("t", ("near", ((2, "AX"),), (2, "BX")), ["ES"],
                                protos.BASE_UNAFFECTED + ["BX", "ES", "SI"])
    assert [r.get("name") for r in ET.fromstring(xml).find("unaffected")] == \
        protos.BASE_UNAFFECTED + ["SI"]


def test_sidecar_drops_unvalidated(tmp_path):
    import hashlib
    sc = _sidecar(tmp_path)
    names = {f["name"] for f in sc["functions"]}
    for gone in ("U.Failed", "U.NotValidated", "U.Pending", "U.Unk"):
        assert gone not in names, gone
    assert sc["skipped"] == {"unvalidated": 2, "unreviewed": 1, "unknown": 1}
    # every other row is carried, the .gdt's skips included
    assert len(sc["functions"]) == len(SC_ROWS) - 4
    # the header: slug, library version, paired FidDb sha256s, table digest, types
    assert (sc["slug"], sc["library"], sc["table_sha256"]) == ("70", "7.0 (1992)", "ab" * 32)
    assert sc["format"] == protos.SIDECAR_FORMAT
    assert sc["fidbs"] == [
        {"file": "turbo-pascal-real-mode.fidb", "sha256": hashlib.sha256(b"combined").hexdigest()},
        {"file": "turbo-pascal-7-real-mode.fidb", "sha256": hashlib.sha256(b"family").hexdigest()}]
    assert sc["pstrings"] == [80, 256]
    assert sorted(x["name"] for x in sc["structures"]) == ["FileRec", "Real48", "TextRec"]
    # only validation can admit a row: none passed, none carried
    assert _sidecar(tmp_path, SC_ROWS, [])["functions"] == []
    # a stale row_sha is refused, as in gdt-spec
    t = protos.read_table(_table(tmp_path / "p.csv", SC_ROWS))
    with pytest.raises(ValueError, match="stale"):
        protos.sidecar("70", t, [], {"U.Far1": ("pass", "0" * 64)}, _fidbs(tmp_path),
                       tmp_path / "r6", "ab" * 32)


def _sidecar_cli(tmp_path: Path, out: Path, fidbs: list[Path], *extra):
    _table(tmp_path / "p.csv", SC_ROWS)
    _structs_csv(tmp_path / "s.csv")
    _validation(tmp_path / "v.csv", SC_PASS, SC_ROWS)
    cmd = [sys.executable, str(ROOT / "scripts/tpprotos"), "sidecar", "--slug", "70",
           "--table", str(tmp_path / "p.csv"), "--structs", str(tmp_path / "s.csv"),
           "--validation", str(tmp_path / "v.csv"), "--out", str(out)]
    for f in fidbs:
        cmd += ["--fidb", str(f)]
    return subprocess.run(cmd + [str(x) for x in extra], capture_output=True, text=True)


@pytest.mark.skipif(not all(f.exists() for f in R6_FIDBS), reason="dist/r6 FidDbs absent")
def test_sidecar_cli_writes_json_and_refuses_existing_out(tmp_path):
    import hashlib
    out = tmp_path / f"{protos.release_stem('70')}.prototypes.json"
    r = _sidecar_cli(tmp_path, out, R6_FIDBS)   # read only, for their sha256
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip().splitlines()[-1] == (
        f"SIDECAR 70: functions={len(SC_ROWS) - 4} conventions=5 skipped unvalidated=2 "
        "unreviewed=1 unknown=1")
    got = json.loads(out.read_text())
    assert got["table_sha256"] == hashlib.sha256((tmp_path / "p.csv").read_bytes()).hexdigest()
    assert got["functions"] == _sidecar(tmp_path)["functions"]
    r = _sidecar_cli(tmp_path, out, R6_FIDBS)
    assert r.returncode == 3 and "exists" in r.stderr


def test_sidecar_cli_refuses_out_in_dist_outside_r10_and_fidb_outside_r6_to_r10(tmp_path):
    for out in (ROOT / "dist" / "sidecar-test.json", ROOT / "dist" / "r5" / "sidecar-test.json",
                ROOT / "dist" / "r6" / "sidecar-test.json", ROOT / "dist" / "r7" / "sidecar-test.json",
                ROOT / "dist" / "r8" / "sidecar-test.json", ROOT / "dist" / "r9" / "sidecar-test.json"):
        assert not out.exists()
        r = _sidecar_cli(tmp_path, out, _fidbs(tmp_path))
        assert r.returncode == 1 and "outside dist/r10" in r.stderr, r.stderr
        assert not out.exists()
    mixed = [R7 / protos.COMBINED_FIDB, R6 / protos.SLUG_FIDB_FAMILY["70"]]
    mixed78 = [R8 / protos.COMBINED_FIDB, R7 / protos.SLUG_FIDB_FAMILY["70"]]
    for bad in (_fidbs(tmp_path), mixed, mixed78):
        r = _sidecar_cli(tmp_path, tmp_path / "sc.json", bad)
        assert r.returncode == 1 and "one of dist/r6, dist/r7, dist/r8, dist/r9, dist/r10" in r.stderr, r.stderr
        assert not (tmp_path / "sc.json").exists()


REL_HDR = ("installer,kind,vector,ordinal,count,target,where,mechanism,probes_ok,probes_fail,"
           "probes_absent,probes_untruthed,ships\n")
REL_ROWS = ("U.Inst,setvec,0x24,,,U.Hand,A.ASM:9,an interrupt 24h handler,3,0,1,0,yes\n"
            "U.Inst,store,,1,2,U.Dflt,A.ASM:7,a default,2,1,0,0,no\n"
            "U.Open,store,,2,2,U.Close,B.ASM:4,a close procedure,1,0,0,2,yes\n")


def _relations_csv(tmp_path: Path, slug="70") -> Path:
    p = tmp_path / f"relations-{slug}.csv"
    p.write_text(REL_HDR + REL_ROWS)
    return p


SHIPPING = [{"installer": "U.Inst", "kind": "setvec", "vector": 0x24, "ordinal": None,
             "count": None, "target": "U.Hand", "where": "A.ASM:9",
             "mechanism": "an interrupt 24h handler"},
            {"installer": "U.Open", "kind": "store", "vector": None, "ordinal": 2, "count": 2,
             "target": "U.Close", "where": "B.ASM:4", "mechanism": "a close procedure"}]


def test_sidecar_includes_only_shipping_relations(tmp_path):
    from tpfidb import relations
    rels = relations.sidecar_relations(_relations_csv(tmp_path), "70")
    want = SHIPPING
    assert rels == want
    assert _sidecar(tmp_path, relations=rels)["relations"] == want
    # another slug's file, or an incomplete row, is refused
    with pytest.raises(ValueError):
        relations.sidecar_relations(_relations_csv(tmp_path, "701"), "70")
    bad = tmp_path / "relations-70.csv"
    bad.write_text(REL_HDR + "U.Inst,setvec,,,,U.Hand,A.ASM:9,m,1,0,0,0,yes\n")
    with pytest.raises(ValueError):
        relations.sidecar_relations(bad, "70")


@pytest.mark.skipif(not all(f.exists() for f in R6_FIDBS), reason="dist/r6 FidDbs absent")
def test_sidecar_cli_relations_adds_the_shipping_rows(tmp_path):
    """The CLI: --relations adds the key, and its count to the last line."""
    out = tmp_path / "sc.json"
    r = _sidecar_cli(tmp_path, out, R6_FIDBS, "--relations", _relations_csv(tmp_path))
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip().splitlines()[-1].endswith(" relations=2")
    assert json.loads(out.read_text())["relations"] == SHIPPING


def test_sidecar_relations_key_is_optional_for_old_reader(tmp_path):
    """Without --relations the sidecar is as before (no key); with it, only `relations` is
    added: the format string and every key ApplyTpPrototypes.java requires are unchanged."""
    from tpfidb import relations
    old = _sidecar(tmp_path)
    new = _sidecar(tmp_path, relations=relations.sidecar_relations(_relations_csv(tmp_path),
                                                                   "70"))
    assert "relations" not in old
    assert set(new) - set(old) == {"relations"}
    assert {k: new[k] for k in old} == old
    assert new["format"] == protos.SIDECAR_FORMAT == "tp-fidb prototypes sidecar 1"
    java = (ROOT / "ghidra_scripts" / "ApplyTpPrototypes.java").read_text()
    for k in ("format", "slug", "library", "category", "table_sha256", "pstrings",
              "structures", "conventions", "functions", "fidbs"):
        assert f'"{k}"' in java and k in new


@pytest.mark.skipif(not all(f.exists() for f in R7_FIDBS), reason="dist/r7 FidDbs absent")
def test_sidecar_cli_pairs_with_dist_r7(tmp_path):
    out = tmp_path / "sc.json"
    r = _sidecar_cli(tmp_path, out, R7_FIDBS)   # read only, for their sha256
    assert r.returncode == 0, r.stderr
    assert [f["file"] for f in json.loads(out.read_text())["fidbs"]] == [p.name for p in R7_FIDBS]


# --- BuildTpGdt.java (Ghidra) ------------------------------------------------------------

def _prefs_guard():
    r = subprocess.run(["scripts/ghidra-headless", "--check-prefs"],
                       cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, "prefs guard: a user FidDb is registered:\n" + r.stdout


def _headless(proj: Path, *script_args, timeout=600):
    proj.mkdir(parents=True, exist_ok=True)
    r = subprocess.run(
        [str(ROOT / "scripts/ghidra-headless"), str(proj), "p", "-noanalysis", "-deleteProject",
         "-scriptPath", str(ROOT / "ghidra_scripts"), "-preScript", "BuildTpGdt.java",
         *map(str, script_args)],
        capture_output=True, text=True, timeout=timeout)
    return r.stdout + r.stderr


def _script_lines(text: str, tag: str) -> list[list[str]]:
    out = []
    for line in text.splitlines():
        i = line.find(tag + "\t")
        if i >= 0:
            out.append(line[i:].rstrip().removesuffix(" (GhidraScript)").split("\t"))
    return out


def _build_fails(tmp_path: Path, name: str, spec: dict, proj: str, why: str) -> None:
    """A build of `spec` fails with `why` in its output and leaves no OUT behind."""
    (tmp_path / f"{name}.json").write_text(json.dumps(spec))
    out = tmp_path / name / f"{protos.release_stem('70')}.gdt"
    out.parent.mkdir()
    text = _headless(tmp_path / proj, tmp_path / f"{name}.json", out)
    assert "BUILDTPGDT FAILED" in text and why in text, text[-3000:]
    assert "BUILDTPGDT OK" not in text
    assert not out.exists()


@pytest.mark.ghidra
def test_build_tp_gdt_roundtrip(tmp_path):
    _prefs_guard()
    spec = tmp_path / "spec.json"
    spec.write_text(json.dumps(_spec(tmp_path)))
    gdt = tmp_path / f"{protos.release_stem('70')}.gdt"
    text = _headless(tmp_path / "proj1", spec, gdt)
    ok = [ln for ln in text.splitlines() if "BUILDTPGDT OK" in ln]
    assert ok and "BUILDTPGDT FAILED" not in text, text[-4000:]
    print(ok[-1])
    assert ok[-1].split("> ", 1)[-1].rstrip().removesuffix(" (GhidraScript)") == \
        "BUILDTPGDT OK functions=3 structures=4"
    assert gdt.is_file() and gdt.stat().st_size > 0

    # reopened in a separate JVM
    text = _headless(tmp_path / "proj2", "--list", gdt)
    assert "BUILDTPGDT LIST OK functions=3 structures=4" in text, text[-4000:]
    assert _script_lines(text, "GDTARCH") == [["GDTARCH", "x86:LE:16:Real Mode", "default"]]
    cat = "/TP-RTL/7.0 (1992)"
    fns = {f[1]: f for f in _script_lines(text, "GDTFUNC")}
    assert sorted(fns) == [f"{cat}/U/Far1", f"{cat}/U/Near1", f"{cat}/U/StrRes"]
    _, _, conv, ret, params, comment = fns[f"{cat}/U/StrRes"]
    assert conv == "__stdcall16far"
    assert ret == "void:0"
    # name:type:length in C order; the byte array keeps its 8 bytes, pointers are 4
    assert params == ("P:void *32 *32:4;S:byte[8]:8;__result:PString80 *32:4")
    assert comment == ("Parameters in C order (reversed from Pascal order). Source: "
                       "A.ASM:3;A.ASM:9. Result pointer is pushed by the caller and not popped "
                       "by the callee.")
    _, _, conv, ret, params, comment = fns[f"{cat}/U/Far1"]
    assert (conv, ret) == ("__stdcall16far", "sword:2")
    assert params == "B:PString256 *32:4;A:word:2"
    assert comment == "Parameters in C order (reversed from Pascal order). Source: U.PAS:10."
    assert fns[f"{cat}/U/Near1"][2:5] == ["__stdcall16near", "void:0", "X:Real48:6"]
    st = {s[1]: s for s in _script_lines(text, "GDTSTRUCT")}
    assert sorted(st) == [f"{cat}/FidDbPairing", f"{cat}/Types/FileRec", f"{cat}/Types/Real48",
                          f"{cat}/Types/TextRec"]
    assert st[f"{cat}/Types/TextRec"][2] == "134"
    assert st[f"{cat}/Types/Real48"][2] == "6"
    assert st[f"{cat}/FidDbPairing"][3] == json.loads(spec.read_text())["pairing"]
    types = {t[1]: t for t in _script_lines(text, "GDTTYPE")}
    assert types[f"{cat}/Types/PString80"][2] == "80"
    assert types[f"{cat}/Types/PString256"][2] == "256"

    # an existing OUT is refused, untouched
    before = gdt.read_bytes()
    text = _headless(tmp_path / "proj3", spec, gdt)
    assert "BUILDTPGDT FAILED" in text and "exists" in text, text[-3000:]
    assert gdt.read_bytes() == before

    # failures part-way leave no OUT behind: an unknown type; a spec offset Ghidra's storage
    # does not give (hand-made: B moved from +4 to +6); a Real48 result (a hidden pointer)
    good = json.loads(spec.read_text())
    bad = json.loads(spec.read_text())
    bad["functions"][-1]["params"][0]["type"] = "nosuchtype"
    _build_fails(tmp_path, "badtype", bad, "proj4", "unknown type nosuchtype")
    bad = json.loads(spec.read_text())
    far1 = next(f for f in bad["functions"] if f["name"] == "Far1")
    far1["params"][0]["offset"] = 6
    _build_fails(tmp_path, "badoff", bad, "proj5", "parameter B gets storage")
    bad = json.loads(spec.read_text())
    far1 = next(f for f in bad["functions"] if f["name"] == "Far1")
    far1["returns"] = "Real48"
    _build_fails(tmp_path, "badret", bad, "proj6", "parameter locations for 2 parameters")
    # Ghidra's x86-16 cspec has no size_alignment_map, so a 4-byte parameter is aligned to 4
    # on the stack: a far pointer at +6 after a word at +4 gets +8 (107 real rows; reported)
    bad = json.loads(spec.read_text())
    far1 = next(f for f in bad["functions"] if f["name"] == "Far1")
    far1["params"] = [{"name": "A", "type": "uint16", "offset": 4, "size": 2},
                      {"name": "B", "type": "ptr(pstr[256])", "offset": 6, "size": 4}]
    _build_fails(tmp_path, "misaligned", bad, "proj7",
                 "parameter B gets storage Stack[0x8]:4, spec says stack+6 size 4")
    assert good == json.loads(spec.read_text())


# --- ApplyTpPrototypes.java (Ghidra) ------------------------------------------------------

APPLY_JAVA = ROOT / "ghidra_scripts" / "ApplyTpPrototypes.java"
NO_REL = " relations=0 derived=0 derived_skipped=0"   # a sidecar with no relations


def test_apply_script_slug_tables_match_protos():
    import re
    text = APPLY_JAVA.read_text()
    for table, want in (("LIBRARY", protos.SLUG_LIBRARY), ("FAMILY", protos.SLUG_FIDB_FAMILY)):
        body = re.search(table + r" = Map\.of\((.*?)\);", text, re.S)[1]
        assert dict(re.findall(r'"([^"]+)",\s*"([^"]+)"', body)) == want, table
    assert f'FORMAT = "{protos.SIDECAR_FORMAT}"' in text
    assert f'COMBINED = "{protos.COMBINED_FIDB}"' in text


def test_release_stem_values():
    assert protos.RELEASE_STEMS == {
        "50": "turbo-pascal-5.0-real-mode",
        "55": "turbo-pascal-5.5-real-mode",
        "60-1990": "turbo-pascal-6.0-1990-real-mode",
        "60-1991": "turbo-pascal-6.0-1991-real-mode",
        "70": "turbo-pascal-7.0-real-mode",
        "701": "turbo-pascal-7.01-real-mode"}
    assert set(protos.RELEASE_STEMS) == set(protos.SLUG_LIBRARY)
    assert protos.release_stem("701") == "turbo-pascal-7.01-real-mode"


def test_release_stem_unknown_slug():
    with pytest.raises(ValueError, match="'71'"):
        protos.release_stem("71")


def test_release_stem_is_the_only_name_source():
    import re
    for java in ("ApplyTpPrototypes.java", "BuildTpGdt.java"):
        text = (ROOT / "ghidra_scripts" / java).read_text()
        body = re.search(r"STEMS = Map\.of\((.*?)\);", text, re.S)[1]
        assert dict(re.findall(r'"([^"]+)",\s*"([^"]+)"', body)) == protos.RELEASE_STEMS, java
    # no old per-release name survives in the code that writes or reads them
    for f in (ROOT / "src/tpfidb/protos.py", ROOT / "scripts/tpprotos",
              ROOT / "ghidra_scripts/BuildTpGdt.java", ROOT / "ghidra_scripts/ApplyTpPrototypes.java"):
        text = f.read_text()
        assert "TP-RTL-<" not in text and "TP-RTL-7" not in text, f
        assert "prototypes-<slug>.json" not in text, f


def test_apply_refuses_old_sidecar_name():
    text = APPLY_JAVA.read_text()
    assert 'f.getName().equals("prototypes-" + slug + ".json")' in text
    assert 'new Refusal("old sidecar name; use " + want)' in text
    assert 'String want = STEMS.get(slug) + ".prototypes.json";' in text
    assert 'if (!f.getName().equals(want))' in text


def test_gdt_spec_keep_shared_base_names(tmp_path):
    rows = [
        ["Graph3.Circle", "pascal_far", "far", "X:uint16:stack+4", "", "", "", "G.INT:1",
         "pas_interface", R],
        ["Graph.Circle", "pascal_far", "far", "X:uint16:stack+4", "", "", "", "G.INT:2",
         "pas_interface", R],
    ]
    passed = [("70", "Graph3.Circle", "pass"), ("70", "Graph.Circle", "pass")]
    t = protos.read_table(_table(tmp_path / "p.csv", rows))
    s = protos.read_structs(_structs_csv(tmp_path / "s.csv"))
    v = protos.read_validation(_validation(tmp_path / "v.csv", passed, rows), "70")
    d = tmp_path / "r6"
    skip = protos.gdt_spec("70", t, s, v, _fidbs(tmp_path), d)
    assert skip["functions"] == [] and skip["skipped"]["base_name_not_unique"] == 2
    keep = protos.gdt_spec("70", t, s, v, _fidbs(tmp_path), d, keep_shared_base_names=True)
    assert sorted(f["fid_name"] for f in keep["functions"]) == ["Graph.Circle", "Graph3.Circle"]
    assert keep["skipped"]["base_name_not_unique"] == 0


def test_cli_out_dir_names_after_stem_and_usage(tmp_path):
    _table(tmp_path / "p.csv", GDT_ROWS)
    _structs_csv(tmp_path / "s.csv")
    fidbs = _fidbs(tmp_path)
    _validation(tmp_path / "v.csv", GDT_PASS, GDT_ROWS)
    cmd = [sys.executable, str(ROOT / "scripts/tpprotos"), "gdt-spec", "--slug", "70",
           "--table", str(tmp_path / "p.csv"), "--structs", str(tmp_path / "s.csv"),
           "--validation", str(tmp_path / "v.csv")]
    for f in fidbs:
        cmd += ["--fidb", str(f)]
    r = subprocess.run(cmd, capture_output=True, text=True)   # neither --out nor --out-dir
    assert r.returncode == 2, r.stderr
    r = subprocess.run(cmd + ["--out", "a", "--out-dir", "b"], capture_output=True, text=True)
    assert r.returncode == 2, r.stderr
    h = subprocess.run([sys.executable, str(ROOT / "scripts/tpprotos"), "gdt-spec", "--help"],
                       capture_output=True, text=True).stdout
    assert "--keep-shared-base-names" in h and "MEASUREMENT ONLY" in h


def _java_block(text: str, head: str) -> str:
    """The method starting at `head`, up to its closing brace at one tab, without
    comments, with "spec"/"sidecar" wording and whitespace normalised."""
    import re
    i = text.index(head)
    j = text.index("\n\t}\n", i)
    body = re.sub(r"/\*.*?\*/|//[^\n]*", "", text[i:j], flags=re.S)
    body = re.sub(r"\b(spec|sidecar)\b", "SRC", body)
    return " ".join(body.split())


def test_type_mapping_is_the_same_in_both_scripts():
    a = APPLY_JAVA.read_text()
    b = (ROOT / "ghidra_scripts" / "BuildTpGdt.java").read_text()
    for head in ("private DataType type(String t) {", "private DataType fieldType(int size) {"):
        assert _java_block(a, head) == _java_block(b, head), head


PROBE = ROOT / "local" / "build" / "70" / "OVERLAP"
# two rows with the 70 table's params, returns and clobbers for these names (the citations
# are placeholders): a stack row whose StrP sits at +6 (a 4-byte param at 2 mod 4: storage
# the .gdt cannot hold) and a Real48 register row (tp_real48)
PROBE_ROWS = [
    ["System.DirGet", "pascal_far", "far",
     "Drive:uint8:stack+10;StrP:uint32:stack+6;StrLen:uint16:stack+4", "", "", "",
     "A.ASM:60", "asm_arg", R],
    ["System.RSqrt", "register", "far", R48, "Real48:DX:BX:AX", "", "CX;SI;DI", "A.ASM:61",
     "asm_comment", R],
    # a far register routine in no pattern: tp_reg_far, so callers see extrapop 4
    ["System.LongShl", "register", "far", "DX_AX:uint32:DX:AX;CX:uint16:CX", "uint32:DX:AX",
     "", "", "A.ASM:62", "asm_comment", R],
]


def _apply_headless(proj: Path, *post: list, timeout=600):
    """One headless -process session over the probe copy; each `post` is the argument list
    of one ApplyTpPrototypes.java -postScript, in order. (No -deleteProject: -process
    ignores it; pytest removes tmp_path.)"""
    cmd = [str(ROOT / "scripts/ghidra-headless"), str(proj), "p", "-process", "OVERLAP.EXE",
           "-recursive", "-noanalysis", "-scriptPath", str(ROOT / "ghidra_scripts")]
    for args in post:
        cmd += ["-postScript", "ApplyTpPrototypes.java", *map(str, args)]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return r.stdout + r.stderr


def _sentinels(text: str) -> list[str]:
    out = []
    for line in text.splitlines():
        i = line.find("APPLYTPPROTOTYPES ")
        if i >= 0:
            out.append(line[i:].rstrip().removesuffix(" (GhidraScript)").rstrip())
    return out


def _listing(text: str) -> dict:
    return {p[1]: p for p in _script_lines(text, "TPPROTO")}


@pytest.mark.ghidra
@pytest.mark.skipif(not (PROBE / "OVERLAP.EXE").exists(), reason="Borland input absent")
def test_apply_on_probe_copy(tmp_path):
    import shutil
    _prefs_guard()
    for f in ("OVERLAP.EXE", "NAMES.csv", "SEEDS.csv"):
        shutil.copy(PROBE / f, tmp_path / f)
    (tmp_path / "proj").mkdir()
    r = subprocess.run([str(ROOT / "scripts/fidimport"), "--project", str(tmp_path / "proj/p"),
                        "--folder", "/probe", "--exe", str(tmp_path / "OVERLAP.EXE"),
                        "--names", str(tmp_path / "NAMES.csv"), "--ledger",
                        str(tmp_path / "import.csv"), "--seeds", str(tmp_path / "SEEDS.csv")],
                       capture_output=True, text=True, timeout=900)
    assert r.returncode == 0, r.stderr[-3000:]
    sc = _sidecar(tmp_path, PROBE_ROWS, [("70", n[0], "pass") for n in PROBE_ROWS])
    assert [c["name"] for c in sc["conventions"]] == ["tp_real48", "tp_reg_far", "tp_reg_near"]
    def sc_at(variant):
        d = tmp_path / variant
        d.mkdir()
        return d / f"{protos.release_stem('70')}.prototypes.json"

    good = sc_at("good")
    good.write_text(json.dumps(sc))
    proj = tmp_path / "proj"

    def ledger(name):
        with open(tmp_path / name, newline="") as f:
            return list(csv.DictReader(f))

    # 1. apply (default source type AI), saved
    text = _apply_headless(proj, [good, tmp_path / "l1.csv"])
    assert _sentinels(text) == [
        "APPLYTPPROTOTYPES OK applied=3 skipped=0 conventions=3/3" + NO_REL], text[-4000:]
    led = {x["name"]: x for x in ledger("l1.csv") if x["action"] != "type"}
    assert [(x["action"], n) for n, x in led.items()] == [
        ("convention", "tp_real48"), ("convention", "tp_reg_far"), ("convention", "tp_reg_near"),
        ("applied", "System.DirGet"), ("applied", "System.RSqrt"), ("applied", "System.LongShl")]
    dg = led["System.DirGet"]
    # analysis had found RETF 8 already; the purge is the parameter bytes, the same 8
    assert (dg["convention"], dg["convention_after"], dg["purge"], dg["purge_before"],
            dg["purge_after"]) == ("__stdcall16far", "__stdcall16far", "8", "8", "8")
    ls = led["System.LongShl"]   # a register row: purge kept, none asked
    assert (ls["convention"], ls["convention_after"], ls["purge"]) == ("tp_reg_far",
                                                                      "tp_reg_far", "")
    assert ls["convention_before"] and ls["purge_before"] == ls["purge_after"]

    # 2. one session: refusals, a failure part-way (rolled back), then a read-back
    badlib_path, badfidb_path, half_path = sc_at("badlib"), sc_at("badfidb"), sc_at("half")
    old_path = tmp_path / "old" / "prototypes-70.json"
    old_path.parent.mkdir()
    old_path.write_bytes(good.read_bytes())
    bad_lib = json.loads(good.read_text())
    bad_lib["library"] = "7.01"
    badlib_path.write_text(json.dumps(bad_lib))
    bad_fidb = json.loads(good.read_text())
    bad_fidb["fidbs"][0] = "turbo-pascal-real-mode.fidb"
    badfidb_path.write_text(json.dumps(bad_fidb))
    half = json.loads(good.read_text())
    half["conventions"] = []
    rs = next(f for f in half["functions"] if f["name"] == "System.RSqrt")
    rs["convention"] = "unknown"   # a real change, made first ...
    dgr = next(f for f in half["functions"] if f["name"] == "System.DirGet")
    dgr["params"][0]["storage"] = {"registers": ["QQ"]}   # ... then a failure
    half["functions"] = [rs, dgr]
    half_path.write_text(json.dumps(half))
    text = _apply_headless(proj, [good, tmp_path / "l1.csv"],
                           [badlib_path, tmp_path / "l2.csv"],
                           [badfidb_path, tmp_path / "l2.csv"],
                           [good, tmp_path / "l3.csv", "DEFAULT"],
                           [half_path, tmp_path / "l4.csv"],
                           ["--list", good],
                           [old_path, tmp_path / "l7.csv"])
    s = _sentinels(text)
    assert len(s) == 7, text[-4000:]
    assert s[0].startswith("APPLYTPPROTOTYPES REFUSED:") and "already exists" in s[0]
    assert s[1].startswith("APPLYTPPROTOTYPES REFUSED:") and "7.0 (1992)" in s[1]
    assert s[2].startswith("APPLYTPPROTOTYPES REFUSED:") and "not an object" in s[2]
    assert s[3].startswith("APPLYTPPROTOTYPES USAGE:") and "DEFAULT" in s[3]
    assert s[4].startswith("APPLYTPPROTOTYPES FAILED:") and "no register QQ" in s[4]
    assert s[5] == "APPLYTPPROTOTYPES LIST OK functions=3"
    assert s[6] == ("APPLYTPPROTOTYPES REFUSED: old sidecar name; use "
                    "turbo-pascal-7.0-real-mode.prototypes.json"), s[6]
    assert not (tmp_path / "l7.csv").exists()
    for n in ("l2.csv", "l3.csv", "l4.csv"):
        assert not (tmp_path / n).exists(), n
    assert _script_lines(text, "TPCONV") == [["TPCONV", c, "present"] for c in
                                             ("tp_real48", "tp_reg_far", "tp_reg_near")]
    got = _listing(text)
    # name, address, convention, signature source, purge, custom, return, params, stack
    # refs, extrapop
    d = got["System.DirGet"]
    assert d[3:7] == ["__stdcall16far", "AI", "8", "true"] and d[7] == "void:<VOID>"
    assert d[8] == "Drive:byte:Stack[0xa]:1:AI;StrP:dword:Stack[0x6]:4:AI;" \
                   "StrLen:word:Stack[0x4]:2:AI"
    # the measurement: each stack reference in the body lands on the parameter whose table
    # offset it is, so Ghidra's stack offset IS the table's entry offset (no conversion)
    assert d[9] == "4=StrLen;6=StrP;10=Drive"
    assert d[10] == "12"   # purge 8 + the far return address
    q = got["System.RSqrt"]   # the failed run's first change was rolled back
    assert q[3:7] == ["tp_real48", "AI", "0", "true"]
    assert q[7] == "Real48:DX:2,BX:2,AX:2" and q[8] == "R1:Real48:DX:2,BX:2,AX:2:AI"
    assert q[10] == "4"
    # a caller's decompiler sees the RETF routine pop its 4-byte return address
    lsh = got["System.LongShl"]
    assert lsh[3] == "tp_reg_far" and lsh[10] == "4", lsh
    assert lsh[7] == "dword:DX:2,AX:2" and lsh[8] == "DX_AX:dword:DX:2,AX:2:AI;CX:word:CX:2:AI"

    # 3. conventions Ghidra rejects (a join with no earlier entry for its pieces; tp_reg_far
    #    made invalid too): logged; the functions keep custom storage and their own
    #    convention; source IMPORTED
    broken = ('<prototype name="{}" extrapop="unknown" stackshift="4"><input>'
              '<pentry minsize="5" maxsize="6"><addr space="join" piece1="DX" piece2="BX" '
              'piece3="AX"/></pentry></input><output/></prototype>\n')
    both_path, one_path = sc_at("both"), sc_at("one")
    both = json.loads(good.read_text())
    for c in both["conventions"][:2]:
        c["xml"] = broken.format(c["name"])
    both_path.write_text(json.dumps(both))
    # 4. only tp_real48 rejected: its function falls back to tp_reg_far, never `unknown`
    one = json.loads(good.read_text())
    one["conventions"][0]["xml"] = broken.format("tp_real48")
    one_path.write_text(json.dumps(one))
    text = _apply_headless(proj, [both_path, tmp_path / "l5.csv", "IMPORTED"],
                           ["--list", good],
                           [one_path, tmp_path / "l6.csv"],
                           ["--list", good])
    s = _sentinels(text)
    assert s == ["APPLYTPPROTOTYPES OK applied=3 skipped=0 conventions=1/3" + NO_REL,
                 "APPLYTPPROTOTYPES LIST OK functions=3",
                 "APPLYTPPROTOTYPES OK applied=3 skipped=0 conventions=2/3" + NO_REL,
                 "APPLYTPPROTOTYPES LIST OK functions=3"], text[-4000:]
    led = ledger("l5.csv")
    conv = [x["detail"] for x in led if x["action"] == "convention"]
    assert conv[0].startswith("convention tp_real48 rejected: ") and "overlap" in conv[0]
    assert conv[1].startswith("convention tp_reg_far rejected: ")
    rq = next(x for x in led if x["name"] == "System.RSqrt")
    assert (rq["convention_before"], rq["convention_after"]) == ("tp_real48", "tp_real48")
    assert "fallback tp_reg_far rejected too" in rq["detail"]
    lists = [_listing(t) for t in text.split("LIST OK")[:2]]
    q = lists[0]["System.RSqrt"]
    assert q[3:7] == ["tp_real48", "IMPORTED", "0", "true"]
    assert q[8] == "R1:Real48:DX:2,BX:2,AX:2:IMPORTED"
    assert lists[0]["System.LongShl"][3] == "tp_reg_far"   # its own, kept
    rq = next(x for x in ledger("l6.csv") if x["name"] == "System.RSqrt")
    assert (rq["convention"], rq["convention_after"]) == ("tp_real48", "tp_reg_far")
    q = lists[1]["System.RSqrt"]
    assert q[3] == "tp_reg_far" and q[10] == "4" and q[8] == "R1:Real48:DX:2,BX:2,AX:2:AI"
    print(conv[0])


# --- Task 12: validation on the probes ---------------------------------------------------

VAL_ROWS = [
    ["U.Far1", "pascal_far", "far", "A:uint16:stack+8;B:ptr(pstr[256]):stack+4", "int16:AX",
     "", "", "U.PAS:10", "pas_interface", R],
    ["U.StrRes", "pascal_far", "far", "S:uint8[8]:stack+8;P:ptr(ptr(void)):stack+4",
     "ptr(pstr[80]):stack+16", "", "", "A.ASM:3;A.ASM:9", "hand", R],
    ["U.Reg", "register", "far", "AX:uint16:AX", "", "", "", "A.ASM:20", "asm_comment", R],
    ["U.Pair", "register", "near", "DX_AX:uint32:DX:AX;CL:uint8:CL", "uint32:DX:AX", "", "",
     "A.ASM:21", "asm_comment", R],
    ["U.Unk", "unknown", "", "", "", "", "", "unknown: no source", "hand", R],
]


def test_validate_spec_rows():
    t = [list(r) for r in VAL_ROWS]
    spec = protos.validate_spec("70", t, {"U.Pair"})
    assert spec["format"] == protos.VALIDATE_FORMAT
    assert (spec["slug"], spec["library"]) == ("70", "7.0 (1992)")
    rows = {r["name"]: r for r in spec["rows"]}
    assert sorted(rows) == ["U.Far1", "U.Pair", "U.Reg", "U.StrRes"]   # no unknown row
    assert rows["U.Far1"] == {"name": "U.Far1", "kind": "pascal_far", "distance": "far",
                              "bytes": 6, "in": [], "out": ["AX"]}
    # a string result pointer is not popped, and is no register result
    assert (rows["U.StrRes"]["bytes"], rows["U.StrRes"]["out"]) == (12, [])
    assert rows["U.Pair"] == {"name": "U.Pair", "kind": "register", "distance": "near",
                              "bytes": 0, "in": ["DX", "AX", "CL"], "out": ["DX", "AX"]}
    assert spec["callees"] == {"U.Pair": {"in": ["DX", "AX", "CL"], "out": ["DX", "AX"]}}
    with pytest.raises(ValueError, match="U.Far1"):
        protos.validate_spec("70", t, {"U.Far1"})    # a callee must be a register row
    # an unreviewed row is not validated
    t[2][-1] = "pending"
    assert "U.Reg" not in {r["name"] for r in protos.validate_spec("70", t, set())["rows"]}


def _chk(name, program, check, result, detail=""):
    return {"name": name, "program": program, "check": check, "result": result,
            "detail": detail}


def test_validation_pass_rule(tmp_path):
    rows = [list(r) for r in VAL_ROWS]
    checks = [
        # U.Far1: passes in both programs -> pass
        _chk("U.Far1", "P1", "ret_bytes", "pass"), _chk("U.Far1", "P1", "ret_distance", "pass"),
        _chk("U.Far1", "P2", "ret_bytes", "pass"), _chk("U.Far1", "P2", "ret_distance", "pass"),
        # U.StrRes: passes in P1, one check fails in P2 -> fail
        _chk("U.StrRes", "P1", "ret_bytes", "pass"),
        _chk("U.StrRes", "P2", "ret_bytes", "fail", "pops 8 at 1000:0010"),
        _chk("U.StrRes", "P2", "ret_distance", "pass"),
        # U.Reg: absent everywhere -> fail
        _chk("U.Reg", "P1", "present", "absent"), _chk("U.Reg", "P2", "present", "absent"),
        # U.Pair: passes where held, absent elsewhere -> pass
        _chk("U.Pair", "P1", "in_live", "pass"), _chk("U.Pair", "P2", "present", "absent"),
    ]
    v = protos.validation_rows("70", rows, checks, ["P1", "P2"])
    got = {r[1]: r for r in v}
    assert {n: r[2] for n, r in got.items()} == {
        "U.Far1": "pass", "U.StrRes": "fail", "U.Reg": "fail", "U.Pair": "pass"}
    assert got["U.StrRes"][3] == _sha_of(VAL_ROWS, "U.StrRes")
    assert got["U.StrRes"][4:] == ["2/2", "ret_bytes@P2: pops 8 at 1000:0010"]
    assert got["U.Reg"][4:] == ["0/2", "absent in every program"]
    assert got["U.Pair"][4:] == ["1/2", ""]
    out = tmp_path / "v.csv"
    protos.write_validation(v, out)
    # the CSV is what gdt-spec and sidecar read (detail columns after row_sha are ignored)
    assert protos.read_validation(out, "70") == {r[1]: (r[2], r[3]) for r in v}
    protos.check_validation("70", rows, protos.read_validation(out, "70"))
    # every row must have a line from every program
    with pytest.raises(ValueError, match="U.Pair.*P2"):
        protos.validation_rows("70", rows, checks[:-1], ["P1", "P2"])
    # and a line for a name the spec does not hold is an error
    with pytest.raises(ValueError, match="U.Nope"):
        protos.validation_rows("70", rows, checks + [_chk("U.Nope", "P1", "present", "absent")],
                               ["P1", "P2"])


def test_read_checks_and_sentinels(tmp_path):
    p = tmp_path / "c.csv"
    p.write_text("name,program,check,result,detail\n"
                 'U.Far1,P1,ret_bytes,fail,"row 6; pops 4 at 1000:0001"\n')
    assert protos.read_checks(p) == [_chk("U.Far1", "P1", "ret_bytes", "fail",
                                          "row 6; pops 4 at 1000:0001")]
    p.write_text("name,program,check,result,detail\nU.Far1,P1,ret_bytes,maybe,\n")
    with pytest.raises(ValueError, match="maybe"):
        protos.read_checks(p)


def test_index_programs(tmp_path):
    (tmp_path / "idata").mkdir()
    (tmp_path / "idata" / "~index.dat").write_text(
        "VERSION=1\n/\n/Turbo Pascal\n/Turbo Pascal/7.0 (1992)\n"
        "/Turbo Pascal/7.0 (1992)/real-mode\n  0000001a:OVERLAP.EXE:7f01\n"
        "  0000001b:PROBE87.EXE:7f02\n/Turbo Pascal/7.01/real-mode\n  00000023:X.EXE:7f03\n"
        "NEXT-ID:2c\n")
    assert protos.index_programs(tmp_path, "/Turbo Pascal/7.0 (1992)/real-mode") == [
        "OVERLAP.EXE", "PROBE87.EXE"]
    assert protos.index_programs(tmp_path, "/Turbo Pascal/5.5/real-mode") == []


# The Ghidra tests copy the probe project (the driver does), so local/ghidra is never opened.
TPFID6 = ROOT / "local" / "ghidra" / "tpfid6" / "tpfid6"
DIRGET = ["System.DirGet", "pascal_far", "far",
          "Drive:uint8:stack+10;StrP:uint32:stack+6;StrLen:uint16:stack+4", "", "", "",
          "A.ASM:60", "asm_arg", R]
LONGMUL = ["System.LongMul", "register", "far", "DX_AX:uint32:DX:AX;BX_CX:uint32:BX:CX",
           "uint32:DX:AX", "", "", "A.ASM:62", "asm_comment", R]


def _validate_cli(tmp_path: Path, rows: list[list[str]], slug="70", program="OVERLAP.EXE"):
    _prefs_guard()
    tmp_path.mkdir(parents=True, exist_ok=True)
    table = _table(tmp_path / "t.csv", rows)
    out = tmp_path / "v.csv"
    r = subprocess.run([sys.executable, str(ROOT / "scripts/tpprotos"), "validate",
                        "--slug", slug, "--table", str(table), "--project", str(TPFID6),
                        "--work", str(tmp_path / "work"), "--program", program,
                        "--out", str(out)],
                       capture_output=True, text=True, timeout=1800)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    assert f"VALIDATE {slug}: rows={len(rows)} " in r.stdout, r.stdout
    with open(out, newline="") as f:
        v = {x["name"]: x for x in csv.DictReader(f)}
    checks = protos.read_checks(tmp_path / f"checks-{slug}.csv")
    return v, {(c["name"], c["check"]): c for c in checks}


@pytest.mark.ghidra
@pytest.mark.skipif(not TPFID6.with_suffix(".gpr").exists(), reason="Borland input absent")
def test_ret_size_mismatch_excludes_row(tmp_path):
    # DirGet pops 8; a row saying 6 bytes fails ret_bytes; LongMul's true row passes
    bad = list(DIRGET)
    bad[3] = "Drive:uint8:stack+8;StrP:uint32:stack+4"
    v, c = _validate_cli(tmp_path, [bad, LONGMUL])
    assert v["System.DirGet"]["status"] == "fail"
    assert c[("System.DirGet", "ret_bytes")]["result"] == "fail"
    assert c[("System.DirGet", "ret_bytes")]["detail"].startswith("row 6; pops 8 at ")
    assert c[("System.DirGet", "ret_distance")]["result"] == "pass"
    assert c[("System.DirGet", "present")]["result"] == "pass"
    assert v["System.LongMul"]["status"] == "pass", c


@pytest.mark.ghidra
@pytest.mark.skipif(not TPFID6.with_suffix(".gpr").exists(), reason="Borland input absent")
def test_register_in_not_live_fails(tmp_path):
    # LongMul with an extra In register its code never reads (SI: measured) fails in_live;
    # its true row passes in the other test, and DirGet's true row passes here
    bad = list(LONGMUL)
    bad[3] = LONGMUL[3] + ";SI:uint16:SI"
    v, c = _validate_cli(tmp_path, [DIRGET, bad])
    assert v["System.DirGet"]["status"] == "pass", c
    assert v["System.LongMul"]["status"] == "fail"
    assert c[("System.LongMul", "in_live")] == _chk(
        "System.LongMul", "OVERLAP.EXE", "in_live", "fail", "not live at entry: SI")
    assert c[("System.LongMul", "out_written")]["result"] == "pass"


LONGSHL = ["System.LongShl", "register", "far", "DX_AX:uint32:DX:AX;CX:uint16:CX",
           "uint32:DX:AX", "", "", "A.ASM:63", "asm_comment", R]
PRINTSTRING = ["System.PrintString", "register", "near", "CS_BX:uint32:CS:BX", "", "", "",
               "A.ASM:64", "asm_comment", R]


@pytest.mark.ghidra
@pytest.mark.skipif(not TPFID6.with_suffix(".gpr").exists(), reason="Borland input absent")
def test_pass_through_result_and_cs_override_read(tmp_path):
    # ruling B: LongShl returns DX:AX unshifted on its zero-count path; DX and AX are both
    # In and Out, so that path satisfies must-write. Ruling D: PrintString reads its string
    # through a cs: override, which counts as a read of CS.
    v, c = _validate_cli(tmp_path, [LONGSHL, PRINTSTRING])
    assert v["System.LongShl"]["status"] == "pass", c
    # ruling I1: credited only at the return inside the body that the zero-count path reaches
    assert c[("System.LongShl", "out_written")]["detail"] == \
        "DX AX at 2 return points (1 pass-through return: DX AX)"
    assert v["System.PrintString"]["status"] == "pass", c
    assert c[("System.PrintString", "in_live")]["detail"] == "CS BX"


@pytest.mark.ghidra
@pytest.mark.skipif(not TPFID6.with_suffix(".gpr").exists(), reason="Borland input absent")
def test_out_only_register_unwritten_still_fails(tmp_path):
    # the same code with DX Out only (not In): the zero-count path leaves it unwritten
    bad = list(LONGSHL)
    bad[3] = "AX:uint16:AX;CX:uint16:CX"
    v, c = _validate_cli(tmp_path, [bad])
    assert v["System.LongShl"]["status"] == "fail"
    d = c[("System.LongShl", "out_written")]
    assert d["result"] == "fail" and d["detail"].startswith("not written: DX at "), d


def _table_rows(slug: str, *names: str) -> list[list[str]]:
    rows = {r[0]: r for r in protos.read_table(ROOT / f"reports/prototypes-{slug}.csv")}
    return [rows[n] for n in names]



@pytest.mark.ghidra
@pytest.mark.skipif(not TPFID6.with_suffix(".gpr").exists(), reason="Borland input absent")
def test_prologue_thunk_needs_a_witness(tmp_path):
    # ruling A: Graph3.Draw's own body ends in a near `ret n`; it satisfies the far row only
    # when another row whose entry calls the same prologue target passed through the thunk
    # path in the same program (Graph3.Arc here)
    alone, c = _validate_cli(tmp_path / "a", _table_rows("55", "Graph3.Draw"), "55",
                             "PROBEUNI.EXE")
    assert alone["Graph3.Draw"]["status"] == "fail"
    assert c[("Graph3.Draw", "ret_distance")]["detail"].startswith("far row; near return at ")
    v, c = _validate_cli(tmp_path / "b", _table_rows("55", "Graph3.Draw", "Graph3.Arc"), "55",
                         "PROBEUNI.EXE")
    assert v["Graph3.Arc"]["status"] == "pass"
    assert v["Graph3.Draw"]["status"] == "pass", c
    assert c[("Graph3.Draw", "ret_distance")]["detail"].startswith(
        "far via prologue thunk (first call to ")


@pytest.mark.ghidra
@pytest.mark.skipif(not TPFID6.with_suffix(".gpr").exists(), reason="Borland input absent")
def test_exits_unresolved_flow_and_conservative_liveness(tmp_path):
    rows = [
        # I2: Int2Str has one return in its body and one reached through a jump out of it;
        # a near row claiming 2 bytes fails at BOTH (the exit's return is checked too)
        ["System.Int2Str", "pascal_near", "near", "X:uint16:stack+2", "", "", "", "A.ASM:70",
         "hand", R],
        # I2: a void pascal row on code with an unresolved computed jump fails ret_bytes
        ["System.RandFloat", "pascal_far", "far", "", "", "", "", "A.ASM:71", "hand", R],
        # I3: GetIORes zeroes AX first (`xor ax,ax`): a write, so an In AX is not live
        ["System.GetIORes", "register", "", "AX:uint16:AX", "", "", "", "A.ASM:72",
         "asm_comment", R],
        # I3: RSin reads BX only after a call to a routine with no validated row (RealCmp),
        # which may define it
        ["System.RSin", "register", "far", R48, "Real48:DX:BX:AX", "", "CX;SI;DI", "A.ASM:73",
         "asm_comment", R],
    ]
    v, c = _validate_cli(tmp_path, rows)
    assert {n: x["status"] for n, x in v.items()} == dict.fromkeys(
        ["System.Int2Str", "System.RandFloat", "System.GetIORes", "System.RSin"], "fail")
    d = c[("System.Int2Str", "ret_bytes")]["detail"]
    assert d.startswith("row 2; pops 0 at ") and d.count("pops 0 at ") == 2, d
    assert d.endswith("(1 in the body, 1 via 1 hop)"), d
    d = c[("System.RandFloat", "ret_bytes")]["detail"]
    assert "unresolved flow at " in d, d
    assert c[("System.GetIORes", "in_live")]["detail"] == "not live at entry: AX"
    assert c[("System.RSin", "in_live")]["detail"] == "not live at entry: BX"



# --- final-review fixes -------------------------------------------------------------------

def test_gdt_spec_skips_base_names_two_units_share(tmp_path):
    # Apply Function Data Types matches only the part after the last `.`: a definition whose
    # base name another FID name of the library shares (validated or not) would land on the
    # other unit's function, so it stays out of the .gdt (the sidecar matches Unit.Name)
    rows = [
        ["Graph3.Circle", "pascal_far", "far", "X:uint16:stack+4", "", "", "", "G.INT:1",
         "pas_interface", R],
        ["Graph.Circle", "pascal_far", "far", "X:uint16:stack+4;Y:uint16:stack+6", "", "",
         "", "G.INT:2", "pas_interface", R],
        ["Graph3.Only", "pascal_far", "far", "X:uint16:stack+4", "", "", "", "G.INT:3",
         "pas_interface", R],
        ["Crt.WriteChar", "unknown", "", "", "", "", "", "unknown: no source", "hand", R],
        ["System.WriteChar", "pascal_far", "far", "", "", "", "", "S.INT:4",
         "pas_interface", R],
    ]
    spec = _spec(tmp_path, rows, [("70", "Graph3.Circle", "pass"), ("70", "Graph3.Only", "pass"),
                                  ("70", "System.WriteChar", "pass")])
    assert [f["fid_name"] for f in spec["functions"]] == ["Graph3.Only"]
    assert spec["skipped"]["base_name_not_unique"] == 2
    assert spec["skipped"]["unvalidated"] == 1   # Graph.Circle


def _gdt_cli_v(tmp_path: Path, validation: Path):
    _table(tmp_path / "p.csv", GDT_ROWS)
    _structs_csv(tmp_path / "s.csv")
    fidbs = _fidbs(tmp_path)
    cmd = [sys.executable, str(ROOT / "scripts/tpprotos"), "gdt-spec", "--slug", "70",
           "--table", str(tmp_path / "p.csv"), "--structs", str(tmp_path / "s.csv"),
           "--validation", str(validation), "--out", str(tmp_path / "o.json")]
    for f in fidbs:
        cmd += ["--fidb", str(f)]
    return subprocess.run(cmd, capture_output=True, text=True)


def test_gdt_spec_and_sidecar_cli_refuse_a_missing_validation_file(tmp_path):
    for sub in ("gdt-spec", "sidecar"):
        _table(tmp_path / "p.csv", GDT_ROWS)
        _structs_csv(tmp_path / "s.csv")
        cmd = [sys.executable, str(ROOT / "scripts/tpprotos"), sub, "--slug", "70",
               "--table", str(tmp_path / "p.csv"), "--structs", str(tmp_path / "s.csv"),
               "--validation", str(tmp_path / "none.csv"), "--out", str(tmp_path / "o.json")]
        for f in _fidbs(tmp_path):
            cmd += ["--fidb", str(f)]
        r = subprocess.run(cmd, capture_output=True, text=True)
        assert r.returncode == 1 and "no validation file" in r.stderr, (sub, r.stderr)
        assert not (tmp_path / "o.json").exists()


def test_table_cli_refuses_an_rtl_tree_of_another_version(tmp_path):
    for slug, wrong in (("701", "rtl00"), ("70", "rtl01"), ("55", "rtl01")):
        rtl = tmp_path / wrong
        rtl.mkdir(exist_ok=True)
        r = subprocess.run([sys.executable, str(ROOT / "scripts/tpprotos"), "table",
                            "--slug", slug, "--listfid", str(tmp_path / "none.tsv"),
                            "--int-dir", str(tmp_path), "--rtl", str(rtl),
                            "--out", str(tmp_path / "p.csv"),
                            "--structs", str(tmp_path / "s.csv")],
                           capture_output=True, text=True)
        assert r.returncode == 2 and "contradicts" in r.stderr, (slug, r.stderr)


def test_table_rtl_tree_derives_from_the_slug():
    assert protos.rtl_tree("701", ROOT) == ROOT / "local/round1/rtl01"
    for slug in ("55", "60-1990", "60-1991", "70"):
        assert protos.rtl_tree(slug, ROOT) == ROOT / "local/round1/rtl00"


VALIDATE_JAVA = ROOT / "ghidra_scripts" / "ValidateTpPrototypes.java"


def test_validate_script_text_parity():
    j = VALIDATE_JAVA.read_text()
    assert f'FORMAT = "{protos.VALIDATE_FORMAT}";' in j
    assert f'sb.append("{",".join(protos.CHECKS_HEADER)}\\n");' in j
    # the driver parses `VALIDATETPPROTOTYPES OK program=<name> ...`
    assert 'println("VALIDATETPPROTOTYPES OK program=" + prog + " rows="' in j
    t = (ROOT / "scripts" / "tpprotos").read_text()
    assert '"VALIDATETPPROTOTYPES "' in t and '"VALIDATETPPROTOTYPES OK "' in t
    assert 'removeprefix("program=")' in t


# --- MeasureGdtApply.java (Ghidra) -------------------------------------------------------

MEASURE_JAVA = ROOT / "ghidra_scripts" / "MeasureGdtApply.java"


def test_measure_gdt_apply_runs_the_gui_command():
    """The measurement is only worth its verdict if it runs what the GUI action runs:
    ApplyFunctionDataTypesAction passes (category, null, USER_DEFINED, true, true)."""
    j = MEASURE_JAVA.read_text()
    assert ("new ApplyFunctionDataTypesCmd(\n\t\t\t\t\tdtm.getRootCategory(), null, "
            "SourceType.USER_DEFINED, true, true)") in j
    assert ('w.println("function,entry,name,signature_before,signature_after,'
            'definition_applied");') in j
    # the function-count bracket refuses before anything is written or OK is printed
    bracket = j.index("if (nfuncAfter != nfuncBefore) {\n\t\t\t\tthrow new IllegalStateException(")
    assert bracket < j.index("new PrintWriter(tmp") < j.index('"MEASUREGDTAPPLY OK functions="')
    header = j.split("//@category")[0]
    for s in ("MEASUREGDTAPPLY OK functions=", "MEASUREGDTAPPLY FAILED: ",
              "MEASUREGDTAPPLY DEFS base=", "MEASUREGDTAPPLY functions before=",
              "MEASUREGDTAPPLY RENAMED "):
        assert f'"{s}' in j, s                                   # printed
        assert "//   " + s.rstrip() in header or "as " + s.rstrip() in header, s  # documented


# a test-local Ghidra script: on a raw import, make one function per "OFFSET:NAME" argument
MKFUNCS_JAVA = """\
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.symbol.SourceType;

public class MkFuncs extends GhidraScript {
	@Override
	public void run() throws Exception {
		for (String a : getScriptArgs()) {
			String[] p = a.split(":", 2);
			Address at = currentProgram.getMinAddress().add(Integer.parseInt(p[0], 16));
			disassemble(at);
			currentProgram.getFunctionManager().createFunction(p[1], at,
				new ghidra.program.model.address.AddressSet(at), SourceType.ANALYSIS);
		}
		println("MKFUNCS OK n=" + getScriptArgs().length);
	}
}
"""


def _measure(tmp_path: Path, name: str, spec: dict) -> tuple[str, dict]:
    d = tmp_path / name
    d.mkdir()
    (d / "spec.json").write_text(json.dumps(spec))
    gdt = d / f"{protos.release_stem('70')}.gdt"
    text = _headless(d / "pb", d / "spec.json", gdt)
    assert "BUILDTPGDT OK" in text, text[-3000:]
    (d / "MkFuncs.java").write_text(MKFUNCS_JAVA)
    (d / "raw.bin").write_bytes(b"\xcb" * 0x30)           # RETF at every offset
    (d / "pm").mkdir()
    r = subprocess.run(
        [str(ROOT / "scripts/ghidra-headless"), str(d / "pm"), "p", "-import", str(d / "raw.bin"),
         "-loader", "BinaryLoader", "-processor", "x86:LE:16:Real Mode", "-noanalysis",
         "-deleteProject", "-scriptPath", f"{ROOT / 'ghidra_scripts'};{d}",
         "-postScript", "MkFuncs.java", "0:U.Far1", "10:V.Far1", "20:U.Near1",
         "-postScript", "MeasureGdtApply.java", str(gdt), str(d / "m.csv")],
        capture_output=True, text=True, timeout=600)
    text = r.stdout + r.stderr
    assert "MKFUNCS OK n=3" in text and "MEASUREGDTAPPLY OK" in text, text[-4000:]
    with open(d / "m.csv", newline="") as f:
        return text, {x["name"]: x for x in csv.DictReader(f)}


@pytest.mark.ghidra
def test_measure_gdt_apply_bare_name_matching(tmp_path):
    """Synthetic: the archive names definitions by the bare name, so V.Far1 gets U's Far1
    when V has none, and neither gets anything when V's Far1 differs."""
    _prefs_guard()
    cat = "/TP-RTL/7.0 (1992)"
    text, m = _measure(tmp_path, "one", _spec(tmp_path))
    assert "MEASUREGDTAPPLY OK functions=3 changed=3" in text, text[-3000:]
    assert m["U.Far1"]["definition_applied"] == f"{cat}/U/Far1"
    assert m["V.Far1"]["definition_applied"] == f"{cat}/U/Far1"      # the other unit's
    assert m["U.Near1"]["definition_applied"] == f"{cat}/U/Near1"
    assert {x["function"] for x in m.values()} == {"existing"}

    rows = GDT_ROWS + [["V.Far1", "pascal_far", "far", "A:uint16:stack+4", "", "", "",
                        "V.PAS:1", "pas_interface", R]]
    spec = protos.gdt_spec("70", protos.read_table(_table(tmp_path / "p2.csv", rows)),
                           protos.read_structs(_structs_csv(tmp_path / "s2.csv")),
                           protos.read_validation(_validation(
                               tmp_path / "v2.csv", GDT_PASS + [("70", "V.Far1", "pass")],
                               rows), "70"),
                           _fidbs(tmp_path, sub="r6b"), tmp_path / "r6b",
                           keep_shared_base_names=True)
    text, m = _measure(tmp_path, "two", spec)
    assert "MEASUREGDTAPPLY DEFS" in text and "shared=1" in text, text[-3000:]
    assert m["U.Far1"]["definition_applied"] == "none (multiple definitions)"
    assert m["V.Far1"]["definition_applied"] == "none (multiple definitions)"
    assert m["U.Near1"]["definition_applied"] == f"{cat}/U/Near1"


def test_asm_results_override_sets_a_result_and_refuses_when_stale():
    row = protos.ProtoRow("Crt.CrtRead", "pascal_far", "FileP:ptr:stack+4", source="CRT.ASM:578",
                          source_kind="asm_arg", distance="far")
    got = protos._asm_result(row)
    assert (got.returns, got.source) == ("uint16:AX", "CRT.ASM:578;CRT.ASM:649-653")
    col = {h: i for i, h in enumerate(protos.PROTO_HEADER)}
    protos.check_cells(protos.row_cells(got), col)
    with pytest.raises(ValueError, match="ASM_RESULTS"):
        protos._asm_result(protos.ProtoRow("Crt.CrtRead", "pascal_far", "FileP:ptr:stack+4",
                                           "uint16:AX", source="CRT.ASM:578",
                                           source_kind="asm_arg", distance="far"))
    with pytest.raises(ValueError, match="ASM_RESULTS"):
        protos._asm_result(protos.ProtoRow("Crt.CrtRead", source_kind="hand"))


# --- ruling C1: INT 21h with a constant DOS file-handle function writes AX ----------------

# a test-local Ghidra script: disassemble and create a function (with its flow body) per
# "OFFSET:NAME" argument
MKFLOWFUNCS_JAVA = """\
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;

public class MkFlowFuncs extends GhidraScript {
	@Override
	public void run() throws Exception {
		for (String a : getScriptArgs()) {
			String[] p = a.split(":", 2);
			Address at = currentProgram.getMinAddress().add(Integer.parseInt(p[0], 16));
			disassemble(at);
			if (createFunction(at, p[1]) == null) {
				throw new IllegalStateException("no function at " + at);
			}
		}
		println("MKFLOWFUNCS OK n=" + getScriptArgs().length);
	}
}
"""

# name -> (offset, code). Every function ends in a far return and returns AX (pascal_far, no
# parameters), except T.Live, a register row reading BL after the INT.
DOS_FUNCS = {
    "T.AhImm": (0x00, "b43f" "cd21" "cb"),          # AH := 3Fh (read); INT 21h
    "T.AxImm": (0x10, "b8023d" "cd21" "cb"),        # AX := 3D02h (AH = 3Dh, open)
    "T.AhReg": (0x20, "88dc" "cd21" "cb"),          # AH := BL: not a constant
    "T.OtherBlock": (0x30, "b43f" "eb00" "cd21" "cb"),  # the INT starts a new block
    "T.NotHandle": (0x40, "b409" "cd21" "cb"),      # AH := 09h: not a handle function
    "T.Int16": (0x50, "b43f" "cd16" "cb"),          # INT 16h, not 21h
    "T.Live": (0x60, "b43f" "cd21" "88d8" "cb"),    # BL read after the INT
    "T.AhAdd": (0x70, "b43f" "80c400" "cd21" "cb"),  # AH := 3Fh, then ADD AH, 0: not a copy
    "T.CallBetween": (0x80, "b43f" "e80600" "cd21" "cb"),  # a CALL (to a RETF) in between
}


@pytest.mark.ghidra
def test_dos_handle_int21_writes_ax_for_must_write_only(tmp_path):
    _prefs_guard()
    code = bytearray(b"\xcb" * 0x90)
    for off, hexcode in DOS_FUNCS.values():
        b = bytes.fromhex(hexcode)
        code[off:off + len(b)] = b
    (tmp_path / "raw.bin").write_bytes(bytes(code))
    (tmp_path / "MkFlowFuncs.java").write_text(MKFLOWFUNCS_JAVA)
    rows = [{"name": n, "kind": "pascal_far", "distance": "far", "bytes": 0, "in": [],
             "out": ["AX"]} for n in DOS_FUNCS if n != "T.Live"]
    rows.append({"name": "T.Live", "kind": "register", "distance": "far", "bytes": 0,
                 "in": ["BL"], "out": ["AX"]})
    spec = {"format": protos.VALIDATE_FORMAT, "slug": "70",
            "library": protos.SLUG_LIBRARY["70"], "callees": {}, "rows": rows}
    (tmp_path / "spec.json").write_text(json.dumps(spec))
    (tmp_path / "pm").mkdir()
    folder = f"p/Turbo Pascal/{protos.SLUG_LIBRARY['70']}/real-mode"
    # import and make the functions; then validate the saved program (the validator reads
    # its project folder, which an import in progress does not have yet)
    r = subprocess.run(
        [str(ROOT / "scripts/ghidra-headless"), str(tmp_path / "pm"), folder,
         "-import", str(tmp_path / "raw.bin"), "-loader", "BinaryLoader",
         "-processor", "x86:LE:16:Real Mode", "-noanalysis",
         "-scriptPath", f"{ROOT / 'ghidra_scripts'};{tmp_path}",
         "-postScript", "MkFlowFuncs.java",
         *[f"{off:x}:{n}" for n, (off, _) in DOS_FUNCS.items()]],
        capture_output=True, text=True, timeout=600)
    text = r.stdout + r.stderr
    assert f"MKFLOWFUNCS OK n={len(DOS_FUNCS)}" in text, text[-4000:]
    r = subprocess.run(
        [str(ROOT / "scripts/ghidra-headless"), str(tmp_path / "pm"), folder,
         "-process", "raw.bin", "-readOnly", "-noanalysis",
         "-scriptPath", str(ROOT / "ghidra_scripts"),
         "-postScript", "ValidateTpPrototypes.java", str(tmp_path / "spec.json"),
         str(tmp_path / "out.csv")],
        capture_output=True, text=True, timeout=600)
    text = r.stdout + r.stderr
    assert "VALIDATETPPROTOTYPES OK program=raw.bin rows=9 pass=2 fail=7" in text, text[-4000:]
    c = {(x["name"], x["check"]): x for x in protos.read_checks(tmp_path / "out.csv")}
    for n in ("T.AhImm", "T.AxImm"):
        assert c[(n, "result_written")]["result"] == "pass", c[(n, "result_written")]
        assert c[(n, "result_written")]["detail"] == "AX at 1 return point"
    for n in ("T.AhReg", "T.OtherBlock", "T.NotHandle", "T.Int16", "T.AhAdd", "T.CallBetween"):
        d = c[(n, "result_written")]
        assert d["result"] == "fail", d
        assert d["detail"].startswith("not written: AX at ") and \
            d["detail"].endswith("(body has INT)"), d
    # liveness is unchanged: the credited INT still clobbers, so BL read after it is not live
    assert c[("T.Live", "in_live")]["detail"] == "not live at entry: BL"
    assert c[("T.Live", "out_written")]["result"] == "pass"


def test_dos_handle_functions_documented():
    j = VALIDATE_JAVA.read_text()
    header = j.split("//@category")[0]
    for f in ("3Ch", "3Dh", "3Eh", "3Fh", "40h", "41h", "42h", "44h", "45h", "46h", "56h",
              "57h", "5Ah", "5Bh", "68h"):
        assert f in header, f
        assert f"0x{f[:-1].lower()}" in j, f
