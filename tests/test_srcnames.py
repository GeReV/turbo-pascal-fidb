import re
import subprocess
import sys
from pathlib import Path

import pytest

from tpfidb import srcnames
from tpfidb.srcnames import HEADER, AlignRow, SrcRow, candidates, read_rows, reviewed

ROOT = Path(__file__).parent.parent
SCRIPT = ROOT / "scripts" / "tpsrcnames"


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


def _run(*args):
    return subprocess.run([sys.executable, "-I", str(SCRIPT), *map(str, args)],
                          capture_output=True, text=True)


def test_tpsrcnames_refuses_to_overwrite_reviewed_rows(tmp_path):
    out = tmp_path / "rtl-names-70.csv"
    out.write_text(",".join(HEADER) + "\n" + GOOD.replace("pending", "controller+review") + "\n")
    before = out.read_bytes()
    r = _run("--slug", "70", "--align", tmp_path / "a.csv", "--existing", tmp_path / "n.csv",
             "--known", tmp_path / "k.txt", "--rtl", tmp_path, "--tpl", tmp_path / "T.TPL",
             "--exe", tmp_path / "P.EXE", "--map", tmp_path / "P.MAP",
             "--rtl-names", tmp_path / "h.csv", "--dump-dir", tmp_path / "d", "--out", out)
    assert r.returncode == 3, r.stderr
    assert "controller+review" in r.stderr
    assert out.read_bytes() == before


def test_tpsrcnames_usage_exits_2(tmp_path):
    assert _run("--slug", "70").returncode == 2
    r = _run("--slug", "70", "--align", tmp_path / "a.csv", "--existing", tmp_path / "n.csv",
             "--known", tmp_path / "k.txt", "--rtl", tmp_path, "--tpl", tmp_path / "T.TPL",
             "--exe", tmp_path / "P.EXE", "--map", tmp_path / "P.MAP",
             "--rtl-names", tmp_path / "h.csv", "--dump-dir", tmp_path / "d",
             "--notes", tmp_path / "missing.csv", "--out", tmp_path / "o.csv")
    assert r.returncode == 2 and "missing.csv" in r.stderr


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


def _need(*paths):
    if not all(p.exists() for p in paths):
        pytest.skip("Borland input absent")


TCTL_FILES = {"55": ("201c", "204c", "2071", "2091"), "60-1990": ("078c", "07bc", "07e1", "0801"),
              "60-1991": ("078e", "07be", "07e3", "0803")}


@pytest.mark.parametrize("slug", ["50", "55", "60-1990", "60-1991", "70", "701"])
def test_real_tpsrcnames_batches(tmp_path, slug):
    """The real CLI path (7.x full-link existing names, Crt existing names, Break gate,
    hand notes), every version: 7.x gets Break and drops Int23Handler on LibEntry's address;
    5.5/6.0 have the TCTL file routines (5.5 also the five open-gap entries) and DoFunction's
    hand note; and the run, with --qualify-twins (TP 5.0 spec addendum), reproduces the
    committed batch, every column but reviewer. 5.0 is made with --content-map (README
    "TP 5.0 RTL-source rows") from local/r10/align-cm; its Str2Real row (entry 144, start-only)
    is in the batch since the user reversed ruling 10 (notes/STATE.md). The --known list is a dummy:
    it only picks among aliases, and the batches are the same with it."""
    _need(ROOT / "local" / "tp" / slug / "TURBO.TPL")
    import shutil
    if shutil.which("ndisasm") is None:
        pytest.skip("host ndisasm absent")
    b = ROOT / "local" / "build" / slug / "PROBEUNI"
    rtl = "rtl01" if slug == "701" else "rtl00"
    al = ROOT / "local" / ("r10/align-cm" if slug == "50" else "r6/align")
    _need(b / "PROBEUNI.EXE", al / f"{slug}-System.csv", al / f"{slug}-Crt.csv",
          ROOT / "local" / "round1" / rtl / "SYSTEM.PAS")
    known = tmp_path / "known.txt"
    known.write_text("LibEntry\nHaltError\n")
    out = tmp_path / f"rtl-names-{slug}.csv"
    seven = slug in ("70", "701")
    extra = ["--qualify-twins"]
    extra += [] if seven else ["--names-csv", ROOT / "reports" / f"names-{slug}.csv"]
    if slug == "50":
        _need(al / "50-System-TFIO.csv")
        extra += ["--content-map", "--align", al / "50-System-TFIO.csv"]
        extra += [x for s in ("55", "60-1990", "60-1991", "70", "701") for x in ("--other", s)]
    elif not seven:
        extra += ["--align", _tfio_align(slug, tmp_path)]
    r = _run("--slug", slug, "--align", al / f"{slug}-Crt.csv", "--align", al / f"{slug}-System.csv",
             "--rtl-names", ROOT / "inputs" / "hand-names-7x.csv", "--existing", b / "NAMES.csv",
             "--exe", b / "PROBEUNI.EXE", "--map", b / "PROBEUNI.MAP",
             "--tpl", ROOT / "local" / "tp" / slug / "TURBO.TPL",
             "--rtl", ROOT / "local" / "round1" / rtl, "--known", known,
             "--dump-dir", tmp_path / "dump", "--out", out, *extra)
    assert r.returncode == 0, r.stderr
    rows = {(x.unit, x.name): x for x in read_rows(out)}
    if slug == "50":
        assert rows[("System", "Real2Str")].kind == "entry:143"
    elif seven:
        brk = rows[("Crt", "Break")]
        assert (brk.address, brk.kind, brk.where) == ("0000:0000", "pas", "CRT.PAS:129")
        assert "not proposed System Int23Handler: address named LibEntry" in r.stdout.splitlines()
    else:
        want = dict(zip(("FileRead", "FileWrite", "FileWrDev", "FileClose"),
                        (f"0000:{a}" for a in TCTL_FILES[slug])))
        if slug == "55":
            want |= {"PrintString": "0000:0194", "Terminate": "0000:00dc",
                     "RSin": "0000:0ddc", "RLn": "0000:0e67", "RArcTan": "0000:0fb3"}
        assert {n: rows[("System", n)].address for n in want} == want
        note = srcnames.read_notes(ROOT / "inputs" / "rtl-names-notes.csv", slug)
        assert note[("System", "DoFunction")] in rows[("System", "DoFunction")].evidence
    for x in rows.values():
        assert (tmp_path / "dump" / f"{x.unit}-{x.address.replace(':', '_')}-{x.name}.txt").is_file()
        if x.evidence.startswith("start-only") or ", start-only" in x.evidence:
            # ruling 5: name each place where the body differs (a `:<line>` part)
            assert any(re.search(r"(^|\s):\d", p) for p in x.evidence.split("; ")[3:]), x
    def key(x):   # every column but reviewer; the dump path depends on --dump-dir
        return (x.unit, x.unit_len, x.address, x.name, x.kind, x.where,
                re.sub(r"; dump \S+$", "", x.evidence))
    committed = read_rows(ROOT / "inputs" / f"rtl-names-{slug}.csv")
    # the TFIO rows (file-routines work) carry their stored-offset anchors after the
    # generated evidence: compare that prefix
    ins = {x.name: x for x in committed if "inserted (align-inserts)" in x.evidence
           and slug != "50"}     # 5.0's TFIO rows carry no stored-offset suffix
    assert set(ins) == (set() if seven or slug == "50" else {"FileOpen", "FileAppend"})
    for n, x in ins.items():
        got = key(rows.pop(("System", n)))
        assert key(x)[:6] == got[:6]
        assert x.evidence.startswith(got[6] + "; "), n
    # rows placed through a stored-offset relation (derived-names work), not by the aligner:
    # 6.0 HeapFailure, which tpalign leaves unplaced, so the CLI never proposes it
    rel = {x.name for x in committed if x.evidence.startswith("stored-offset relation: ")}
    assert rel == (set() if slug in ("50", "55", "70", "701") else {"HeapFailure"})
    assert not rel & {n for _, n in rows}
    if slug == "50":   # ruling 10 reversed by the user: Str2Real is in the batch
        assert rows[("System", "Str2Real")].kind == "entry:144"
    twins = {n for (_, n) in rows if n.startswith(("DF48_", "DF87_"))}
    assert twins == {f"{m}_{n}" for m in ("DF48", "DF87")
                     for n in ("GetDigit", "DigitStr", "Power10")}
    assert {key(x) for x in rows.values()} == {key(x) for x in committed
                                               if x.name not in ins and x.name not in rel}


def _tfio_align(slug, tmp_path):
    """The TFIO insert CSV of a 5.5/6.0 slug, as tpalign writes it (inputs/align-inserts.csv)."""
    from tpfidb import rtlalign, rtlnames, tpu
    rtl = ROOT / "local" / "round1" / "rtl00"
    unit = tpu.read_system_unit((ROOT / "local" / "tp" / slug / "TURBO.TPL").read_bytes())
    named = rtlalign.named_entries(slug, unit, rtl, ROOT / "reports" / f"names-{slug}.csv", None)
    linked = rtlnames.link_modules((rtl / "SYSTEM.PAS").read_bytes().decode("latin-1"), {"MSDOS"})
    mods, _ = rtlalign.block_modules(unit, named, rtl, linked)
    pl = rtlalign.system_placements(unit, named, mods, rtl)
    ins = [i for i in rtlalign.read_inserts(ROOT / "inputs" / "align-inserts.csv") if i.slug == slug]
    _, _, ipl = rtlalign.insert_placements(unit, mods, pl, ins[0], rtl)
    out = tmp_path / f"{slug}-System-TFIO.csv"
    out.write_text(rtlalign.insert_csv(ipl, rtlalign.block_starts(unit)))
    return out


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


@pytest.mark.skipif(not all((ROOT / "local" / "r6" / "align" / f"{s}-System.csv").is_file()
                            for s in ("55", "60-1990", "60-1991", "70", "701"))
                    or not (ROOT / "local" / "tp" / "55" / "TURBO.TPL").is_file(),
                    reason="Borland input absent")
def test_real_weak_start_rule_removes_exactly_three_rows():
    """The ruling removes Check8086 (60-1990, 60-1991) and Overflow (55) and nothing else."""
    import runpy
    ns = runpy.run_path(str(SCRIPT), run_name="tpsrcnames_test")
    hit = []
    for s in ("55", "60-1990", "60-1991", "70", "701"):
        v = ns["_layout"](s, ROOT / "inputs" / "hand-names-7x.csv")
        _, np = candidates(v.rows, v.existing, set())
        hit += [(s, lab) for lab, why in np if why.startswith("weak start")]
    assert sorted(hit) == [("55", "Overflow"), ("60-1990", "Check8086"), ("60-1991", "Check8086")]


def test_read_align_takes_an_inserted_modules_own_column(tmp_path):
    from tpfidb import rtlalign
    p = tmp_path / "ins.csv"
    pl = [rtlalign.Placement("Ins", 3, "public", 6, "clean", 2, 2, "", "", block=0, module="III")]
    p.write_text(rtlalign.insert_csv(pl, [0x10]))
    rows = srcnames.read_align(p, {0: "AAA"}, 0x40)
    assert [(r.module, r.into, r.address) for r in rows] == [("III", "AAA", "0000:0016")]
    assert "block 0 = AAA, III inserted (align-inserts)" in srcnames.evidence(rows[0])


# --- module-qualified names for labels shared by two modules (spec addendum, Task 8) ---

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
