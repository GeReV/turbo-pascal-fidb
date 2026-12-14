import re
import subprocess
import sys
from pathlib import Path

import pytest

from tpfidb import srcnames
from tpfidb.srcnames import HEADER, AlignRow, SrcRow, candidates, read_rows, reviewed

ROOT = Path(__file__).parent.parent


def _csv(tmp_path, *rows, header=",".join(HEADER)):
    p = tmp_path / "r.csv"
    p.write_text(header + "\n" + "".join(r + "\n" for r in rows))
    return p


GOOD = "System,5000,0000:0010,Foo,internal,MAIN.ASM:12,clean; 3/3,pending"


def test_read_rows_rejects_bad_kind_and_duplicates(tmp_path):
    assert read_rows(_csv(tmp_path, GOOD)) == [
        SrcRow("System", "5000", "0000:0010", "Foo", "internal", "MAIN.ASM:12", "clean; 3/3",
               "pending")]
    bad = [
        GOOD.replace("internal", "proc"),                     # kind
        GOOD.replace("System", "Dos", 1),                     # unit
        GOOD.replace("0000:0010", "1000:0010"),               # address not full-link/offset
        GOOD.replace("0000:0010", "0000:10"),                 # address not 4+4 hex
        GOOD.replace("5000", "50g0"),                         # unit_len not hex
        GOOD.replace("pending", "me"),                        # reviewer
        GOOD.replace(",Foo,", ",,"),                          # empty name
        GOOD.replace("MAIN.ASM:12", ""),                      # empty where
        GOOD.replace("clean; 3/3", ""),                       # empty evidence
    ]
    for row in bad:
        with pytest.raises(ValueError):
            read_rows(_csv(tmp_path, row))
    with pytest.raises(ValueError, match="header"):
        read_rows(_csv(tmp_path, GOOD, header="unit,address,name"))
    with pytest.raises(ValueError, match="twice"):                      # (unit, address)
        read_rows(_csv(tmp_path, GOOD, GOOD.replace(",Foo,", ",Bar,")))
    with pytest.raises(ValueError, match="twice"):                      # (unit, name)
        read_rows(_csv(tmp_path, GOOD, GOOD.replace("0010", "0020")))
    # the same name in another unit, and entry:<k> kinds, are fine
    rows = read_rows(_csv(tmp_path, GOOD, GOOD.replace("System", "Crt", 1),
                          GOOD.replace("Foo", "Bar").replace("0010", "0030")
                          .replace("internal", "entry:155"),
                          "Crt,0613,0000:0000,Break,pas,CRT.PAS:129,pas,pending"))
    assert [r.kind for r in rows] == ["internal", "internal", "entry:155", "pas"]
    with pytest.raises(ValueError):
        read_rows(_csv(tmp_path, GOOD.replace("internal", "entry:x")))


def test_reviewed_filter(tmp_path):
    rows = read_rows(_csv(tmp_path, GOOD, GOOD.replace("Foo", "Bar").replace("0010", "0020")
                          .replace("pending", "controller+review")))
    assert [r.name for r in reviewed(rows)] == ["Bar"]


def _row(label, offset, status="clean", *, kind="internal", unit="System", block=0,
         module="MAIN", line=None, prev="", nxt="", equal=3, total=3, evidence="",
         call_target="", quarantine="", containing="", extra=0):
    return AlignRow(unit=unit, unit_len=0x5000, block=block if unit == "System" else None,
                    module=module if unit == "System" else "CRT", label=label, kind=kind,
                    line=line if line is not None else 10 + (offset or 0), offset=offset,
                    address="" if offset is None else f"0000:{offset:04x}", status=status,
                    equal=equal, total=total, prev_anchor=prev, next_anchor=nxt,
                    call_target=call_target, evidence=evidence, quarantine=quarantine,
                    containing=containing, extra=extra)


def test_candidates_skip_data_unplaced_anchor():
    pl = [_row("Tab", None, "data"), _row("Lost", None, "unplaced"),
          _row("Edge", None, "boundary"), _row("Old", 0x40, "quarantined", quarantine="why; gate"),
          _row("TextMode", 0x16d, "clean", unit="Crt", prev="TextMode", kind="public"),
          _row("Shifted", 0x50, "anchor", unit="Crt", prev="X"),
          _row("Good", 0x60, "clean", prev="Anch", nxt="Next"),
          _row("Part", 0x70, "start", equal=3, total=5, evidence=":12 MOV -> SUB"),
          _row("Ent", 0x80, "entry", kind="entry:7")]
    rows, np = candidates(pl, {}, set())
    assert [(r.name, r.kind, r.address, r.reviewer) for r in rows] == [
        ("Good", "internal", "0000:0060", "pending"), ("Part", "internal", "0000:0070", "pending"),
        ("Ent", "entry:7", "0000:0080", "pending")]
    assert dict(np) == {"Tab": "data", "Lost": "unplaced", "Edge": "boundary",
                        "Old": "quarantined (why)", "TextMode": "anchor", "Shifted": "anchor"}
    good, part, ent = rows
    assert good.where == "MAIN.ASM:106" and good.unit_len == "5000"
    assert good.evidence.split("; ")[:4] == [
        "clean", "3/3 source instructions matched from the label to the next label",
        "anchors Anch .. Next", "block 0 = MAIN"]
    assert part.evidence.startswith("start-only; 3/5 ") and ":12 MOV -> SUB" in part.evidence
    assert ent.evidence.startswith("entry 7; ")


def test_candidates_skip_named_address():
    pl = [_row("Int23Handler", 0x113, prev="LibEntry"), _row("Fresh", 0x120)]
    rows, np = candidates(pl, {("System", "0000:0113"): "LibEntry"}, set())
    assert [r.name for r in rows] == ["Fresh"]
    assert np == [("Int23Handler", "address named LibEntry")]


ALIASES = [("LibEntry", "public"), ("LibExit", "public"), ("LibExitProc", "public"),
           ("InitTask", "public"), ("Int23Handler", "internal")]


def test_alias_prefers_known_name():
    # MAIN.ASM's five labels on one instruction (56/6.0 real mode): the known name wins even
    # when it is not first in source order
    pl = [_row(n, 0xd5, kind=k, line=216 + i) for i, (n, k) in enumerate(reversed(ALIASES))]
    rows, np = candidates(pl, {}, {"LibEntry", "HaltError"})
    assert [r.name for r in rows] == ["LibEntry"]
    assert sorted(np) == sorted((n, "alias of LibEntry") for n, _ in ALIASES if n != "LibEntry")


def test_alias_without_known_name_takes_first_public():
    pl = [_row("Int23Handler", 0xd5, kind="internal", line=1)] + [
        _row(n, 0xd5, kind=k, line=2 + i) for i, (n, k) in enumerate(ALIASES[:4])]
    rows, np = candidates(pl, {}, set())
    assert [r.name for r in rows] == ["LibEntry"]
    assert ("Int23Handler", "alias of LibEntry") in np
    # no public at all: the first label in source order
    rows, _ = candidates([_row("B", 5, line=3), _row("A", 5, line=2)], {}, set())
    assert [r.name for r in rows] == ["A"]


def test_candidate_conflicting_with_other_version_name_is_flagged():
    pl = [_row("PrintString", 0x194, kind="entry:155", status="entry"), _row("Plain", 0x1a2)]
    other = {("System", "MAIN", "PrintString"): [("70", "WriteMsg")]}
    rows, _ = candidates(pl, {}, set(), other_names=other)
    assert "name differs from 70's WriteMsg for this label" in rows[0].evidence.split("; ")
    assert "name differs" not in rows[1].evidence


def test_same_label_in_two_modules_is_not_proposed():
    pl = [_row("GetDigit", 0x10, block=13, module="STR"), _row("GetDigit", 0x20, block=14,
                                                                module="STR87")]
    rows, np = candidates(pl, {}, set())
    assert rows == []
    assert np == [("GetDigit", "name in modules STR, STR87")] * 2


def test_name_already_used_elsewhere_is_not_proposed():
    pl = [_row("RangeError", 0x37)]
    rows, np = candidates(pl, {("System", "0000:0099"): "RangeError"}, set())
    assert rows == [] and np == [("RangeError", "name already at 0000:0099")]


def test_containing_entry_and_call_target_in_evidence():
    pl = [_row("Inner", 0x30, containing="3 FlushText", call_target="0030"),
          _row("Pub", 0x40, kind="public", containing="3 FlushText")]
    rows, _ = candidates(pl, {}, set())
    ev = rows[0].evidence.split("; ")
    assert "containing entry 3 FlushText" in ev and "call target 0030" in ev
    assert not any(e.startswith("containing") for e in rows[1].evidence.split("; "))


def test_long_mnemonic_runs_are_counted_not_listed():
    ev = srcnames.compact_evidence(
        "code 0106-01f3 (next label); :52-53 CALL CALL missing; after :231 extra "
        + " ".join(["MOV", "PUSH", "XOR", "INT", "RET", "MOV", "JZ", "INC"]))
    assert ev == ["code 0106-01f3 (next label)", ":52-53 CALL CALL missing",
                  "after :231 extra 8 instructions"]


def test_break_row_needs_a_near_ret_before_init():
    crt = bytes([0x55, 0x89, 0xE5, 0x5D, 0xC3, 0xCB, 0x90])
    row, why = srcnames.break_row(crt, 5, {}, 129)
    assert why is None
    assert (row.unit, row.unit_len, row.address, row.name, row.kind, row.where, row.reviewer) == (
        "Crt", "0007", "0000:0000", "Break", "pas", "CRT.PAS:129", "pending")
    assert "near RET at 0004" in row.evidence
    assert srcnames.break_row(crt, 6, {}, 129) == (
        None, "the bytes before @init (0006) do not end in a near RET")       # CB: a far RET
    assert srcnames.break_row(crt, 0, {}, 129) == (None, "no bytes before @init")
    assert srcnames.break_row(crt, None, {}, 129) == (None, "no bytes before @init")
    assert srcnames.break_row(crt, 5, {}, None)[0] is None
    assert srcnames.break_row(crt, 5, {("Crt", "0000:0000"): "X"}, 129) == (None, "address named X")


ALIGN_HDR = ("unit,block,label,kind,line,offset,full_link,status,equal,total,prev_anchor,"
             "next_anchor,candidates,call_target,call_mismatch,evidence,grade,quarantine\n")


def test_read_align_adds_module_length_and_containing_entry(tmp_path):
    p = tmp_path / "a.csv"
    p.write_text(ALIGN_HDR
                 + "System,4,Inner,internal,148,007d,0000:0616,clean,9,9,AppendText,,,,,,,\n"
                 + "System,4,Gone,internal,150,,,unplaced,0,3,AppendText,,,0080,,,,\n")
    rows = srcnames.read_align(p, {4: "TCTL"}, 0x5451, {(4, 0x7d): "105 AppendText"})
    assert rows[0] == AlignRow("System", 0x5451, 4, "TCTL", "Inner", "internal", 148, 0x7d,
                               "0000:0616", "clean", 9, 9, "AppendText", "", "", "", "",
                               "105 AppendText")
    assert (rows[1].offset, rows[1].address, rows[1].call_target) == (None, "", "0080")
    with pytest.raises(ValueError, match="no module"):
        srcnames.read_align(p, {}, 0x5451)
    c = tmp_path / "c.csv"
    c.write_text(ALIGN_HDR.replace(",grade,quarantine", "")
                 + "Crt,,CrtOpen,internal,551,0367,0000:0367,clean,5,5,AssignCrt,,,,,\n")
    (row,) = srcnames.read_align(c, {}, 0x61f)
    assert (row.module, row.block, row.unit_len, row.quarantine) == ("CRT", None, 0x61f, "")


def test_other_version_names_only_differing_names():
    pl = [_row("Int23Handler", 0x113), _row("Same", 0x120), _row("Lost", None, "unplaced"),
          _row("NearInit", 0, unit="Crt")]
    ex = {("System", "0000:0113"): "LibEntry", ("System", "0000:0120"): "Same",
          ("Crt", "0000:0000"): "@init"}
    assert srcnames.other_version_names("70", pl, ex) == {
        ("System", "MAIN", "Int23Handler"): [("70", "LibEntry")]}


TCTL_FILES = {"55": ("201c", "204c", "2071", "2091"), "60-1990": ("078c", "07bc", "07e1", "0801"),
              "60-1991": ("078e", "07be", "07e3", "0803")}


def test_read_notes(tmp_path):
    p = tmp_path / "n.csv"
    p.write_text('slug,unit,label,note\n55,System,Foo,"hand note: a, b"\n'
                 "60-1990,System,Foo,hand note: c\n55,Crt,Foo,hand note: d\n")
    assert srcnames.read_notes(p, "55") == {("System", "Foo"): "hand note: a, b",
                                            ("Crt", "Foo"): "hand note: d"}
    for bad in ("55,System,Foo,no prefix\n", "55,System,Foo,hand note: x; y\n",
                "55,Dos,Foo,hand note: x\n", "55,System,Foo,hand note: x\n55,System,Foo,hand note: y\n"):
        p.write_text("slug,unit,label,note\n" + bad)
        with pytest.raises(ValueError):
            srcnames.read_notes(p, "55")


def test_weak_start_low_match_ratio_is_not_proposed():
    pl = [_row("Weak", 0x10, "start", equal=1, total=22, evidence=":131-151 PUSHF POP -> RETF"),
          _row("Half", 0x20, "start", equal=1, total=2)]
    rows, np = candidates(pl, {}, set())
    assert [r.name for r in rows] == ["Half"]
    assert np == [("Weak", "weak start (1/22, 0 extra)")]


def test_weak_entry_too_much_leading_code_is_not_proposed():
    # an entry whose label instruction is preceded by 8 code-only instructions (> total 2)
    ev = "code 003d-0056 (end); before :90 extra MOV SUB JC SUB JC CMP JC RETF"
    extra = srcnames.unmatched_code(ev, [88, 90])
    assert extra == 8
    pl = [_row("Overflow", 0x3d, "entry", kind="entry:52", equal=1, total=2, evidence=ev,
               extra=extra)]
    rows, np = candidates(pl, {}, set())
    assert rows == [] and np == [("Overflow", "weak start (1/2, 8 extra)")]


def test_trailing_code_after_the_matched_body_does_not_count():
    # DoFunction's shape: the whole source body matched, then a following unlabelled routine
    ev = "code 0106-01f3 (next label); after :231 extra " + " ".join(["MOV"] * 88)
    assert srcnames.unmatched_code(ev, list(range(219, 232))) == 0
    pl = [_row("DoFunction", 0x106, "start", equal=11, total=11, evidence=ev, extra=0)]
    assert [r.name for r in candidates(pl, {}, set())[0]] == ["DoFunction"]
    # interior code (before a matched line), replaced code before the last matched line and
    # a split's helper instruction all count; a replacement at the end does not
    ev = ("after :10 extra NOP NOP; :11 MOV -> SUB; :12 MOV -> MOV MOV (split); "
          ":14 RET -> RETF")
    assert srcnames.unmatched_code(ev, [10, 11, 12, 13, 14]) == 2 + 1 + 1


def test_read_align_takes_an_inserted_modules_own_column(tmp_path):
    from tpfidb import rtlalign
    p = tmp_path / "ins.csv"
    pl = [rtlalign.Placement("Ins", 3, "public", 6, "clean", 2, 2, "", "", block=0, module="III")]
    p.write_text(rtlalign.insert_csv(pl, [0x10]))
    rows = srcnames.read_align(p, {0: "AAA"}, 0x40)
    assert [(r.module, r.into, r.address) for r in rows] == [("III", "AAA", "0000:0016")]
    assert "block 0 = AAA, III inserted (align-inserts)" in srcnames.evidence(rows[0])


# --- module-qualified names for labels shared by two modules ---------------------------

def _twins(**kw48):
    return [_row("GetDigit", 0x10, block=13, module="DF48", **kw48),
            _row("GetDigit", 0x20, block=14, module="DF87")]


def test_qualify_twins_names_both_copies():
    rows, np = candidates(_twins(), {}, set(), qualify_twins=True)
    assert [(r.name, r.address, r.where) for r in rows] == [
        ("DF48_GetDigit", "0000:0010", "DF48.ASM:26"), ("DF87_GetDigit", "0000:0020", "DF87.ASM:42")]
    assert np == []
    ev = rows[0].evidence.split("; ")
    assert "label GetDigit also in DF87: module-qualified name (spec addendum)" in ev
    # the qualified name is two source spellings joined by `_`: label and module stem
    assert srcnames.qualified_name("DF48", "GetDigit") == "DF48_GetDigit"


def test_candidates_refuses_a_label_placed_twice_in_one_module():
    # the twin rule counts modules, so one module holding a code label twice would be
    # silently treated as a single copy: refuse it instead
    ps = [_row("GetDigit", 0x10, module="DF48"), _row("GetDigit", 0x30, module="DF48")]
    for qualify in (False, True):
        with pytest.raises(AssertionError, match="GetDigit placed twice in module DF48"):
            candidates(ps, {}, set(), qualify_twins=qualify)


def test_qualify_twins_respects_weak_start():
    rows, np = candidates(_twins(status="start", equal=1, total=22), {}, set(),
                          qualify_twins=True)
    assert [r.name for r in rows] == ["DF87_GetDigit"]
    assert np == [("GetDigit", "weak start (1/22, 0 extra)")]


def test_qualify_twins_off_by_default():
    rows, np = candidates(_twins(), {}, set())
    assert rows == [] and np == [("GetDigit", "name in modules DF48, DF87")] * 2
    # and off by default, a lone surviving copy keeps today's plain name
    rows, _ = candidates(_twins(status="start", equal=1, total=22), {}, set())
    assert [r.name for r in rows] == ["GetDigit"]


def test_qualified_name_clash_not_proposed():
    # the version already has the qualified name elsewhere
    rows, np = candidates(_twins(), {("System", "0000:0099"): "DF48_GetDigit"}, set(),
                          qualify_twins=True)
    assert [r.name for r in rows] == ["DF87_GetDigit"]
    assert np == [("GetDigit", "name DF48_GetDigit already at 0000:0099")]
    # a source label spelled like the qualified name
    pl = _twins() + [_row("DF48_GetDigit", 0x30, module="OTHER")]
    rows, np = candidates(pl, {}, set(), qualify_twins=True)
    assert sorted(r.name for r in rows) == ["DF48_GetDigit", "DF87_GetDigit"]
    assert [r.address for r in rows if r.name == "DF48_GetDigit"] == ["0000:0030"]
    assert np == [("GetDigit", "name DF48_GetDigit is a label at 0000:0030")]


def test_qualify_twins_ignores_data_labels_and_single_module_labels():
    pl = [_row("Buf", 0x10, "data", kind="data", module="A"), _row("Buf", 0x20, module="B"),
          _row("Solo", 0x30, module="A")]
    rows, _ = candidates(pl, {}, set(), qualify_twins=True)
    assert [r.name for r in rows] == ["Buf", "Solo"]


def test_twin_labels_lists_every_copy():
    pl = _twins(status="start", equal=1, total=22) + [_row("Solo", 0x30)]
    got = srcnames.twin_labels(pl, {}, set())
    assert [(t.label, t.modules, t.module, t.address, t.outcome) for t in got] == [
        ("GetDigit", "DF48 DF87", "DF48", "0000:0010", "weak start (1/22, 0 extra)"),
        ("GetDigit", "DF48 DF87", "DF87", "0000:0020", "proposed DF87_GetDigit")]


def test_label_in_two_mapped_modules_placed_in_one_is_qualified():
    # both modules are linked (their blocks are mapped), the label is placed in DF48 only:
    # it is still a two-module label, so the placed copy gets the qualified name
    rows, np = candidates([_row("GetDigit", 0x100, module="DF48", block=13),
                           _row("GetDigit", None, "unplaced", module="DF87", block=14)],
                          {}, set(), qualify_twins=True)
    assert [(r.name, r.address) for r in rows] == [("DF48_GetDigit", "0000:0100")]
    assert ("GetDigit", "unplaced") in np


def test_label_shared_with_an_unmapped_linked_module_is_not_proposed():
    # 4.0: DF87 is in SYSTEM.PAS's link list but no block maps it, so whether the label is a
    # two-module label is not established: neither name is proposed
    pl = [_row("GetDigit", 0x100, module="DF48", block=13), _row("Solo", 0x120, module="DF48")]
    labels = {"DF48": {"GetDigit", "Solo"}, "DF87": {"GetDigit", "Other"}, "EM87": None}
    un = srcnames.unmapped_twin_copies(pl, ["DF48", "DF87", "EM87"], {"DF48"}, labels.get)
    assert un == {("System", "GetDigit"): ["DF87"]}
    rows, np = candidates(pl, {}, set(), qualify_twins=True, unmapped_copies=un)
    assert [r.name for r in rows] == ["Solo"]
    assert ("GetDigit", "label also in DF87, which SYSTEM.PAS links but no block maps: "
                        "twin status undetermined") in np
    # without --qualify-twins the output is unchanged (the flag is opt-in)
    rows, _ = candidates(pl, {}, set(), unmapped_copies=un)
    assert sorted(r.name for r in rows) == ["GetDigit", "Solo"]


def test_read_rejects(tmp_path):
    p = tmp_path / "r.csv"
    p.write_text("slug,unit,address,name,reason\n40,Crt,0000:0163,CtrlBreak,wrong entry\n"
                 "50,System,0000:0010,X,y\n")
    assert srcnames.read_rejects(p, "40") == {("Crt", "0000:0163", "CtrlBreak"): "wrong entry"}
    assert srcnames.read_rejects(p, "55") == {}
    p.write_text("slug,unit,address,name,reason\n40,Crt,0000:0163,CtrlBreak,a\n"
                 "40,Crt,0000:0163,CtrlBreak,b\n")
    with pytest.raises(ValueError, match="twice"):
        srcnames.read_rejects(p, "40")
    p.write_text("slug,unit,address,name,reason\n40,Graph,0000:0163,X,a\n")
    with pytest.raises(ValueError, match="expected"):
        srcnames.read_rejects(p, "40")
    p.write_text("slug,unit,address,name,reason\n40,Crt,0000:0163,X,\n")
    with pytest.raises(ValueError, match="expected"):
        srcnames.read_rejects(p, "40")
    p.write_text("slug,unit,name\n")
    with pytest.raises(ValueError, match="header"):
        srcnames.read_rejects(p, "40")

