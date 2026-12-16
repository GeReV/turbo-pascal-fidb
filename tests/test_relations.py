import shutil
from pathlib import Path

import pytest

from tpfidb import relations
from tpfidb.relations import Relation, from_source

ROOT = Path(__file__).parent.parent
SLUGS = ("40", "50", "55", "60-1990", "60-1991", "70", "701")


def _rtl(slug):
    return ROOT / "local" / "round1" / ("rtl01" if slug == "701" else "rtl00")


def _need_local(slug):
    if not (_rtl(slug) / "SYSTEM.PAS").exists():
        pytest.skip("Borland input absent")


def _key(r: Relation):
    return (r.installer, r.kind, r.vector, r.ordinal, r.count, r.target)


SETVEC = {("System.InitTurbo", "setvec", 0x00, None, None, "System.Int00Handler"),
          ("System.InitTurbo", "setvec", 0x24, None, None, "System.Int24Handler"),
          ("System.InitTurbo", "setvec", 0x3F, None, None, "System.Int3FHandler"),
          ("Crt.Initialize", "setvec", 0x1B, None, None, "Crt.CtrlBreak")}
STORE = {("System.FileOpen", "store", None, 4, 4, "System.FileClose"),
         ("Crt.CrtOpen", "store", None, 3, 3, "Crt.CrtReturn")}
HEAP = {("System.InitTurbo", "store", None, 1, 1, "System.HeapFailure")}


def test_relations_from_source_7x():
    _need_local("70")
    got = from_source("70", relations.reviewed_names("70", ROOT), _rtl("70"))
    assert {_key(r) for r in got} == SETVEC | STORE | HEAP
    where = {r.target: r.where for r in got}
    assert where["System.HeapFailure"] == "MAIN.ASM:70"
    assert where["System.FileClose"] == "TFIO.ASM:78"
    assert where["Crt.CrtReturn"] == "CRT.ASM:557"
    assert where["Crt.CtrlBreak"] == "CRT.ASM:126"
    assert {r.mechanism for r in got} == set(relations.MECHANISM.values())


@pytest.mark.parametrize("slug", SLUGS)
def test_relations_from_source_every_slug(slug):
    """5.0 and 5.5 have no reviewed HeapFailure (their InitTurbo stores no HeapError default).
    4.0 names none of the interrupt handlers, FileOpen/FileClose or Crt.CtrlBreak (withheld by
    review), so only the Crt close-procedure store remains."""
    _need_local(slug)
    got = from_source(slug, relations.reviewed_names(slug, ROOT), _rtl(slug))
    want = SETVEC | STORE | (set() if slug in ("50", "55") else HEAP)
    if slug == "40":
        want = {("Crt.CrtOpen", "store", None, 3, 3, "Crt.CrtReturn")}
    assert {_key(r) for r in got} == want
    assert all(r.slug == slug for r in got)


def _twin_root(tmp_path, twins: list[list[str]] | None):
    """A synthetic root with one reviewed rtlsrc row, a names CSV, and optionally a
    fid-twins file (invented names, not RTL source)."""
    import csv
    inputs = tmp_path / "data" / "inputs"
    reports = tmp_path / "data" / "reports"
    inputs.mkdir(parents=True)
    reports.mkdir(parents=True)
    (inputs / "rtl-names-40.csv").write_text(
        "unit,unit_len,address,name,kind,where,evidence,reviewer\n"
        "System,2ac1,0000:0010,Alpha,public,MAIN.ASM:1,clean,controller+review\n")
    (reports / "names-40.csv").write_text("address,name,unit,source\n"
                                          "0000:0020,Beta,System,carried\n")
    if twins is not None:
        with open(inputs / "fid-twins-40.csv", "w", newline="") as f:
            w = csv.writer(f, lineterminator="\n")
            w.writerow(["unit", "unit_len", "address", "name", "kind", "full_hash", "evidence",
                        "reviewer"])
            w.writerows(twins)
    return tmp_path


def test_reviewed_names_include_reviewed_fid_twin_rows(tmp_path):
    """tpnames names reviewed fid-twins rows (source fidtwin), so they are reviewed names of
    the slug; a pending row names nothing, and no file changes nothing."""
    base = relations.reviewed_names("40", _twin_root(tmp_path / "a", None))
    assert base == [{"unit": "System", "name": "Alpha"}, {"unit": "System", "name": "Beta"}]
    root = _twin_root(tmp_path / "b", [
        ["System", "2ac1", "0000:0030", "Gamma", "internal", "0123456789abcdef", "same hash",
         "controller+review"],
        ["System", "2ac1", "0000:0040", "Delta", "entry:5", "fedcba9876543210", "same hash",
         "pending"]])
    assert relations.reviewed_names("40", root) == base + [{"unit": "System", "name": "Gamma"}]


def test_reviewed_names_real_40_has_the_fid_twins():
    path = ROOT / "data" / "inputs" / "fid-twins-40.csv"
    if not path.exists():
        pytest.skip("no fid-twins file")
    from tpfidb import srcnames
    twins = {s.name for s in srcnames.reviewed(srcnames.read_twin_rows(path))}
    got = {d["name"] for d in relations.reviewed_names("40", ROOT) if d["unit"] == "System"}
    assert twins and twins <= got


# invented routines (not RTL source): Setup hands two handlers to DOS and stores a default
_MOD = """CODE\tSEGMENT\tBYTE PUBLIC
Setup:
\tMOV\tAX,CS
\tMOV\tDS,AX
\tMOV\tDX,OFFSET OnAlpha
\tMOV\tAX,dosSetInt*256+61H
\tINT\tDOS
\tMOV\tDX,OFFSET OnBeta
\tMOV\tAH,25H
\tMOV\tAL,62H
\tINT\t21H
\tMOV\tDefaultHook.ofs,OFFSET CS:Fallback
\tMOV\tDefaultHook.seg,CS
\tRETF
OnAlpha:
\tIRET
OnBeta:
\tIRET
Fallback:
\tRETF
CODE\tENDS
\tEND
"""
_MECH = {"OnAlpha": "a", "OnBeta": "b", "Fallback": "f"}


def _tree(tmp_path):
    (tmp_path / "SYSTEM.PAS").write_text("unit System;\n{$L KIT.OBJ}\n")
    (tmp_path / "KIT.ASM").write_text(_MOD)
    return tmp_path


def test_relation_never_invents_target(tmp_path):
    """Only reviewed names relate: OnBeta has only a pending row, so its set-vector yields
    nothing; without a reviewed installer nothing relates at all."""
    rtl = _tree(tmp_path)
    rows = [{"unit": "System", "name": "Setup"},
            {"unit": "System", "name": "OnAlpha", "reviewer": "controller+review"},
            {"unit": "System", "name": "OnBeta", "reviewer": "pending"},
            {"unit": "System", "name": "Fallback"}]
    got = {_key(r) for r in from_source("x", rows, rtl, _MECH)}
    assert got == {("System.Setup", "setvec", 0x61, None, None, "System.OnAlpha"),
                   ("System.Setup", "store", None, 1, 1, "System.Fallback")}
    assert from_source("x", rows[1:], rtl, _MECH) == []
    # a reviewed target with no mechanism entry relates to nothing either
    assert from_source("x", rows, rtl, {}) == []


def test_setvec_operands_reads_the_source(tmp_path):
    from tpfidb.rtlsrc import setvec_operands
    rtl = _tree(tmp_path)
    assert setvec_operands(rtl) == {"ONALPHA": [(0x61, "KIT.ASM:5")],
                                    "ONBETA": [(0x62, "KIT.ASM:8")]}


def test_source_store_order_follows_first_store(tmp_path):
    """Pick's shape: P is loaded before Q but first stored after it, so P is 2nd of 2. Two
    targets sharing their first store (R and S, one register on two paths) yield nothing."""
    (tmp_path / "SYSTEM.PAS").write_text("unit System;\n{$L KIT.OBJ}\n")
    (tmp_path / "KIT.ASM").write_text(
        "CODE\tSEGMENT\tBYTE PUBLIC\nPick:\n"
        "\tMOV\tSI,OFFSET P\n\tMOV\tDX,OFFSET Q\n"
        "\tMOV\t[BX].slotA.ofs,DX\n\tMOV\t[BX].slotA.seg,CS\n"
        "\tMOV\t[BX].slotB.ofs,SI\n\tMOV\t[BX].slotB.seg,CS\n"
        "\tMOV\tAX,OFFSET R\n\tTEST\tCL,CL\n\tJZ\t@@9\n\tMOV\tAX,OFFSET S\n"
        "@@9:\tMOV\t[BX].slotC.ofs,AX\n\tMOV\t[BX].slotC.seg,CS\n\tRET\n"
        "P:\n\tRET\nQ:\n\tRET\nR:\n\tRET\nS:\n\tRET\nCODE\tENDS\n\tEND\n")
    rows = [{"unit": "System", "name": n} for n in ("Pick", "P", "Q", "R", "S")]
    got = from_source("x", rows, tmp_path, {"P": "p", "Q": "q", "R": "r", "S": "s"})
    assert {_key(r) for r in got} == {("System.Pick", "store", None, 2, 4, "System.P"),
                                      ("System.Pick", "store", None, 1, 4, "System.Q")}
    assert {r.target: r.where for r in got} == {"System.P": "KIT.ASM:3",
                                                "System.Q": "KIT.ASM:4"}


def test_setvec_operands_masm_radix_and_dx_clobbers(tmp_path):
    """`dosSetInt*256+N` is decimal without an H and hex with one; AL likewise. An XCHG with DX,
    CWD or MUL between the DX load and the INT leaves no operand."""
    from tpfidb.rtlsrc import setvec_operands
    (tmp_path / "KIT.ASM").write_text(
        "CODE\tSEGMENT\tBYTE PUBLIC\nGo:\n"
        "\tMOV\tDX,OFFSET Dec\n\tMOV\tAX,dosSetInt*256+16\n\tINT\tDOS\n"
        "\tMOV\tDX,OFFSET Hex\n\tMOV\tAX,dosSetInt*256+16H\n\tINT\tDOS\n"
        "\tMOV\tDX,OFFSET Lo\n\tMOV\tAH,dosSetInt\n\tMOV\tAL,12\n\tINT\tDOS\n"
        "\tMOV\tDX,OFFSET Xc\n\tXCHG\tBX,DX\n\tMOV\tAX,2501H\n\tINT\tDOS\n"
        "\tMOV\tDX,OFFSET Cw\n\tMOV\tAX,2502H\n\tCWD\n\tINT\tDOS\n"
        "\tMOV\tDX,OFFSET Mu\n\tMOV\tAX,2503H\n\tMUL\tCX\n\tINT\tDOS\n"
        "\tRET\nCODE\tENDS\n\tEND\n")
    assert setvec_operands(tmp_path) == {"DEC": [(16, "KIT.ASM:3")], "HEX": [(0x16, "KIT.ASM:6")],
                                         "LO": [(12, "KIT.ASM:9")]}


def test_unmodelled_store_form_refuses_the_installer(tmp_path):
    """A routine that also stores through STOSW or an `m`/`m+2` word pair gets no store
    relation, and the reason is recorded."""
    rows = [{"unit": "System", "name": n} for n in ("Put", "T")]
    for extra, what in (("\tSTOSW\n", "STOSW at line 5"),
                        ("\tMOV\t[SI],AX\n\tMOV\t[SI+2],CS\n", "word pair at line 5")):
        (tmp_path / "SYSTEM.PAS").write_text("unit System;\n{$L KIT.OBJ}\n")
        (tmp_path / "KIT.ASM").write_text(
            "CODE\tSEGMENT\tBYTE PUBLIC\nPut:\n"
            "\tMOV\tHook.ofs,OFFSET T\n\tMOV\tHook.seg,CS\n" + extra
            + "\tRET\nT:\n\tRET\nCODE\tENDS\n\tEND\n")
        skipped: list[str] = []
        assert from_source("x", rows, tmp_path, {"T": "t"}, skipped) == []
        assert skipped == [f"System.Put: unmodelled store form {what}"]


def test_check_probe_untruthed_and_absent(tmp_path):
    """Installer in the truth, target not: `untruthed`; installer not: `absent`. Neither reads
    the EXE."""
    from tpfidb.names import NameRow, write_names
    truth = tmp_path / "t.csv"
    write_names([NameRow("1002:0000", "Setup", "System", "tpmap")], truth)
    rel = Relation("x", "System.Setup", "setvec", 0x61, None, None, "System.OnAlpha", "K:1", "a")
    assert relations.check_probe(rel, tmp_path / "none.EXE", truth)[0] == "untruthed"
    other = Relation("x", "System.Other", "setvec", 0x61, None, None, "System.OnAlpha", "K:1", "a")
    assert relations.check_probe(other, tmp_path / "none.EXE", truth)[0] == "absent"


def _named_probes(slug: str) -> Path | None:
    """WORK/lib/SLUG of a build that named this slug's probes: scripts/build's default --work
    (local/build-public) first, else the newest local/r<N> generation that has the slug."""
    gens = sorted((p for p in (ROOT / "local").glob("r*") if p.name[1:].isdigit()),
                  key=lambda p: -int(p.name[1:]))
    for base in (ROOT / "local" / "build-public", *gens):
        if (base / "lib" / slug).is_dir():
            return base / "lib" / slug
    return None


@pytest.mark.skipif(shutil.which("ndisasm") is None, reason="host ndisasm absent")
@pytest.mark.parametrize("slug", SLUGS)
def test_check_probe_every_relation_every_probe(slug, tmp_path):
    """Against every probe of the slug, with the truth of `truth_rows`: no relation fails,
    and each is ok in at least one probe."""
    _need_local(slug)
    lib = _named_probes(slug)
    tpl = ROOT / "local" / "tp" / slug / "TURBO.TPL"
    if lib is None or not tpl.exists():
        pytest.skip("Borland input absent (no named probes of the slug)")
    from tpfidb.names import write_names
    rels = from_source(slug, relations.reviewed_names(slug, ROOT), _rtl(slug))
    seen = {r: set() for r in rels}
    for d in sorted(lib.iterdir()):
        exes = sorted((ROOT / "local" / "build" / slug / d.name).glob("*.EXE"))
        if len(exes) != 1 or not (d / "NAMES.csv").exists():
            continue
        truth = tmp_path / f"{d.name}.csv"
        write_names(relations.truth_rows(exes[0], tpl, d / "NAMES.csv",
                                         ROOT / "data" / "inputs" / f"rtl-names-{slug}.csv"), truth)
        for r in rels:
            st, detail = relations.check_probe(r, exes[0], truth)
            assert st != "fail", (d.name, r.target, detail)
            seen[r].add(st)
    assert all("ok" in v for v in seen.values()), seen


# --- held-out scoring on a synthetic program ------------------------------------------------
# System at linear 0 (Ghidra 1000): PUSH CS; POP DS; MOV DX,0040h; MOV AX,2524h; INT 21h; RET,
# so the installer at 1000:0000 hands 1000:0040 to DOS as the 24h handler.

needs_ndisasm = pytest.mark.skipif(shutil.which("ndisasm") is None, reason="host ndisasm absent")
_CODE = (bytes([0x0E, 0x1F, 0xBA, 0x40, 0x00, 0xB8, 0x24, 0x25, 0xCD, 0x21])
         + bytes([0xC3]) * 0x76)
_MAP = ("\n Start  Stop   Length Name               Class\n\n"
        " 00000H 0007FH 00080H System             CODE\n\n"
        "  Address         Publics by Value\n\n 0000:0000       Main\n\n")
_REL = Relation("70", "System.Setup", "setvec", 0x24, None, None, "System.OnAlpha", "K.ASM:1",
                "an interrupt 24h handler")


def _program(d: Path, name="PROG") -> Path:
    import struct
    d.mkdir(parents=True, exist_ok=True)
    size = 32 + len(_CODE)
    hdr = struct.pack("<2sHHHHHHHHHHHHH", b"MZ", size % 512, (size + 511) // 512, 0, 2, 0,
                      0xFFFF, 0, 0x100, 0, 0, 0, 0x1C, 0) + bytes(4)
    exe = d / f"{name}.EXE"
    exe.write_bytes(hdr + _CODE)
    (d / f"{name}.MAP").write_text(_MAP)
    return exe


def _truth(*rows):
    from tpfidb.names import NameRow
    return [NameRow(a, n, "System", "tpmap") for a, n in rows]


@needs_ndisasm
def test_find_target_picks_the_handler(tmp_path):
    exe = _program(tmp_path)
    got, detail = relations.find_target(_REL, exe, _truth(("1000:0000", "Setup")), "1000:0000")
    assert got == 0x40, detail
    other = Relation("70", "System.Setup", "setvec", 0x23, None, None, "System.OnAlpha", "K:1",
                     "m")
    assert relations.find_target(other, exe, _truth(("1000:0000", "Setup")),
                                 "1000:0000")[0] is None


@needs_ndisasm
def test_score_heldout_right_wrong_untruthed_absent(tmp_path):
    """A wrong target is `wrong`, never `untruthed` or `skipped`."""
    exe = _program(tmp_path)
    score = lambda *rows: relations.score_heldout(_REL, exe, _truth(*rows))[0]  # noqa: E731
    assert score(("1000:0000", "Setup"), ("1000:0040", "OnAlpha")) == "right"
    # the target's truth is elsewhere: wrong
    assert score(("1000:0000", "Setup"), ("1000:0050", "OnAlpha")) == "wrong"
    # another name at the derived address, the target not in the truth: wrong
    assert score(("1000:0000", "Setup"), ("1000:0040", "Other")) == "wrong"
    # neither the target nor any name at the derived address: untruthed
    assert score(("1000:0000", "Setup")) == "untruthed"
    # the installer is not in the truth: absent
    assert score(("1000:0000", "Main")) == "absent"
    # the relation picks no single target: skipped
    other = Relation("70", "System.Setup", "setvec", 0x23, None, None, "System.OnAlpha", "K:1",
                     "m")
    assert relations.score_heldout(other, exe, _truth(("1000:0000", "Setup")))[0] == "skipped"


def test_truth_rows_drops_detection_gated_rows(tmp_path):
    """truth_rows never keeps the names_csv rtlsrc rows (tpnames' detection-gated ones); with
    no reviewed rtl-names row it returns the rest without reading the TPL."""
    from tpfidb.names import NameRow, write_names
    exe = _program(tmp_path)
    names = tmp_path / "n.csv"
    write_names([NameRow("1000:0000", "Setup", "System", "tpmap"),
                 NameRow("1000:0040", "OnAlpha", "System", "rtlsrc")], names)
    rtl = tmp_path / "rtl.csv"
    rtl.write_text("unit,unit_len,address,name,kind,where,evidence,reviewer\n")
    got = relations.truth_rows(exe, tmp_path / "none.TPL", names, rtl)
    assert [(r.address, r.name) for r in got] == [("1000:0000", "Setup")]


def test_truth_rows_reads_a_truth_file_with_alias_rows(tmp_path):
    """A held-out TRUTH.csv may hold `tpmap-alias` rows (4.0, GR3DEMO): truth_rows reads it as
    truth and keeps them, and check_probe reads the file it is written to."""
    from tpfidb.names import NameRow, write_names
    exe = _program(tmp_path)
    alias = [NameRow("1000:0000", "HiResColor", "Graph3", "tpmap-alias"),
             NameRow("1000:0000", "GraphBackground", "Graph3", "tpmap-alias")]
    names = tmp_path / "TRUTH.csv"
    write_names(alias + [NameRow("1000:0040", "Plot", "Graph3", "tpmap")], names)
    rtl = tmp_path / "rtl.csv"
    rtl.write_text("unit,unit_len,address,name,kind,where,evidence,reviewer\n")
    got = relations.truth_rows(exe, tmp_path / "none.TPL", names, rtl)
    assert got[:2] == alias and len(got) == 3
    rel = Relation("x", "Graph3.HiResColor", "setvec", 0x61, None, None, "Graph3.Gone", "K:1",
                   "a")
    assert relations.check_probe(rel, tmp_path / "none.EXE", names)[0] == "untruthed"
