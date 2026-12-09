"""Headless Ghidra import + name apply. Slow: run with `uv run pytest -m ghidra`."""
import csv
import struct
import subprocess
from pathlib import Path

import pytest

from tpfidb.names import NameRow, qualified, read_names, write_names
from tpfidb.validate import linear

ROOT = Path(__file__).resolve().parent.parent
FIX = Path(__file__).parent / "fixtures" / "owlib"
FIDIMPORT = ROOT / "scripts" / "fidimport"
HEADLESS = ROOT / "scripts" / "ghidra-headless"
SCRIPTS = ROOT / "ghidra_scripts"

pytestmark = pytest.mark.ghidra


def _owmap_csv(dest: Path) -> Path:
    out = subprocess.run(
        [str(ROOT / "scripts" / "owmap"), str(FIX / "PROBE.MAP")],
        capture_output=True, text=True, check=True,
    )
    dest.write_text(out.stdout)
    return dest


def _import(tmp_path, names_csv, name="proj", exe="PROBE.EXE", extra=(), ledger=None,
            folder="Lib/Ver/Variant"):
    proj = tmp_path / "ghproj"
    proj.mkdir(exist_ok=True)
    ledger = ledger or tmp_path / f"{name}-ledger.csv"
    r = subprocess.run(
        [str(FIDIMPORT), "--project", f"{proj}/{name}", "--folder", folder,
         "--exe", str(FIX / exe), "--names", str(names_csv), "--ledger", str(ledger), *extra],
        capture_output=True, text=True, timeout=900,
    )
    return r, ledger, proj


def _export(tmp_path, proj, name="proj", prog="PROBE.EXE"):
    out = tmp_path / f"{name}-funcs.csv"
    r = subprocess.run(
        [str(HEADLESS), str(proj), f"{name}/Lib/Ver/Variant", "-process", prog, "-noanalysis", "-readOnly",
         "-scriptPath", str(SCRIPTS), "-postScript", "ExportFunctions.java", str(out)],
        capture_output=True, text=True, timeout=900,
    )
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    assert "SCRIPT ERROR" not in r.stdout + r.stderr
    with open(out, newline="") as f:
        return list(csv.DictReader(f))


def test_apply_probe_names(tmp_path):
    names = _owmap_csv(tmp_path / "names.csv")
    rows = read_names(names)
    assert len(rows) >= 13
    r, ledger, proj = _import(tmp_path, names)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]

    funcs = {f["address"]: f for f in _export(tmp_path, proj)}
    for row in rows:
        f = funcs[row.address]
        assert f["name"] == qualified(row), (row, f)
        assert f["source"] == "IMPORTED", (row, f)
    with open(ledger, newline="") as f:
        led = list(csv.DictReader(f))
    assert len(led) == len(rows)
    # Every PROBE row must land on a function auto-analysis already found: created == 0.
    # With a wrong load segment ApplyNames would CREATE functions at the wrong addresses.
    assert all(row["created"] == "0" for row in led), led
    assert list(led[0])[:4] == ["address", "old_name", "new_name", "created"]


def test_apply_conflicts(tmp_path):
    rows = read_names(_owmap_csv(tmp_path / "base.csv"))
    by = {r.name: r for r in rows}
    # a_fill's body is 1000:00b9..00de: 1000:00c0 lies strictly inside it.
    mid = NameRow("1000:00c0", "mid", "lib_a", "test")
    # a second, different address claiming a_add's qualified name.
    dup = NameRow(by["a_neg"].address, "a_add", "lib_a", "test")
    good = [by["a_add"], by["a_fill"]]
    names = tmp_path / "conf.csv"
    write_names(good + [mid, dup], names)

    r, ledger, proj = _import(tmp_path, names)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    with open(ledger, newline="") as f:
        led = {row["address"]: row for row in csv.DictReader(f)}
    assert len(led) == 4
    assert led["1000:00c0"]["created"] == "0"
    assert led["1000:00c0"]["note"].startswith("skipped: inside body of")
    assert led[dup.address]["created"] == "0"
    assert led[dup.address]["note"].startswith("skipped: duplicate name")

    funcs = {f["address"]: f for f in _export(tmp_path, proj)}
    assert funcs[by["a_add"].address]["name"] == "lib_a.a_add"
    assert "1000:00c0" not in funcs  # no function was carved out of a_fill
    assert funcs[dup.address]["name"] != "lib_a.a_add"  # left alone


def test_apply_probe_names_no_analysis(tmp_path):
    """Without analysis every row takes the create path; the count bracket must balance."""
    names = _owmap_csv(tmp_path / "names.csv")
    rows = read_names(names)
    r, ledger, proj = _import(tmp_path, names, extra=["--no-analysis"])
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    with open(ledger, newline="") as f:
        led = list(csv.DictReader(f))
    assert len(led) == len(rows)
    assert all(row["created"] == "1" for row in led), led
    funcs = {f["address"]: f for f in _export(tmp_path, proj)}
    for row in rows:
        assert funcs[row.address]["name"] == qualified(row)
        assert funcs[row.address]["source"] == "IMPORTED"


def _program_names(proj, name="proj"):
    idx = proj / f"{name}.rep" / "idata" / "~index.dat"
    return idx.read_text(errors="replace") if idx.exists() else ""


def test_failed_apply_rolls_back_new_project(tmp_path):
    bad = tmp_path / "bad.csv"
    bad.write_text("not,the,right,header\n1000:0000,x,u,t\n")
    ledger = tmp_path / "led.csv"
    r, ledger, proj = _import(tmp_path, bad, ledger=ledger)
    assert r.returncode == 1, r.stdout[-2000:] + r.stderr[-2000:]
    assert "log kept at" in r.stderr
    # project created by this run is gone (only the lock file beside it may remain)
    assert [p.name for p in proj.iterdir()] == [".proj.fidimport.lock"]
    assert not ledger.exists()


def test_failed_apply_rolls_back_program_in_existing_project(tmp_path):
    good = _owmap_csv(tmp_path / "names.csv")
    r, ledger, proj = _import(tmp_path, good)
    assert r.returncode == 0, r.stderr[-2000:]
    before = ledger.read_text()
    assert "PROBE.EXE" in _program_names(proj)

    bad = tmp_path / "bad.csv"
    bad.write_text("not,the,right,header\n")
    r2, _, _ = _import(tmp_path, bad, exe="HELD.EXE", ledger=ledger)
    assert r2.returncode == 1, r2.stdout[-2000:] + r2.stderr[-2000:]
    idx = _program_names(proj)
    assert "HELD.EXE" not in idx and "PROBE.EXE" in idx
    assert ledger.read_text() == before

    # an existing program is refused up front, exit 2, nothing touched
    r3, _, _ = _import(tmp_path, good, ledger=ledger)
    assert r3.returncode == 3
    assert "already exists" in r3.stderr
    assert ledger.read_text() == before


def test_same_program_in_two_folders_imports(tmp_path):
    """The existence check is folder-scoped: PROBE.EXE under a second folder is allowed,
    and the same folder is still refused (exit 3)."""
    names = _owmap_csv(tmp_path / "names.csv")
    r1, ledger1, proj = _import(tmp_path, names, folder="Lib/V1/default")
    assert r1.returncode == 0, r1.stdout[-2000:] + r1.stderr[-2000:]
    ledger2 = tmp_path / "led2.csv"
    r2, _, _ = _import(tmp_path, names, folder="Lib/V2/default", ledger=ledger2)
    assert r2.returncode == 0, r2.stdout[-2000:] + r2.stderr[-2000:]
    r3, _, _ = _import(tmp_path, names, folder="Lib/V2/default", ledger=ledger2)
    assert r3.returncode == 3, r3.stderr[-1000:]
    for folder in ("V1", "V2"):
        out = tmp_path / f"funcs-{folder}.csv"
        r = subprocess.run(
            [str(HEADLESS), str(proj), f"proj/Lib/{folder}/default", "-process", "PROBE.EXE",
             "-noanalysis", "-readOnly", "-scriptPath", str(SCRIPTS),
             "-postScript", "ExportFunctions.java", str(out)],
            capture_output=True, text=True, timeout=900,
        )
        assert r.returncode == 0 and out.exists(), r.stdout[-2000:]


def test_second_row_at_same_address_is_skipped(tmp_path):
    rows = read_names(_owmap_csv(tmp_path / "base.csv"))
    by = {r.name: r for r in rows}
    first = by["a_add"]
    second = NameRow(first.address, "other_name", "lib_a", "test")
    names = tmp_path / "dupaddr.csv"
    write_names([first, second], names)
    r, ledger, proj = _import(tmp_path, names)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    with open(ledger, newline="") as f:
        led = list(csv.DictReader(f))
    assert len(led) == 2
    assert led[0]["new_name"] == "lib_a.a_add"
    assert led[1]["note"] == "skipped: address already named lib_a.a_add"
    assert led[1]["new_name"] == ""
    funcs = {f["address"]: f for f in _export(tmp_path, proj)}
    assert funcs[first.address]["name"] == "lib_a.a_add"


# --- seeds (Task 7) ------------------------------------------------------------------------
# PROBE.EXE's C runtime, from PROBE.MAP: __exit_ (0519) falls through into
# __do_exit_with_msg_ (0536), which ends in the DOS terminate call (function 4Ch). exit_ (077e) does its
# cleanup and JMPs to __exit_. Auto-analysis alone makes 0519 one 258-byte body running over
# 0536, and finds no function at 0536 or 077e (baseline measured 2026-12-08).
EXIT, DO_EXIT, EXIT_C = "1000:0519", "1000:0536", "1000:077e"


def _seeds(path, rows):
    path.write_text("address,noreturn\n" + "".join(f"{a},{n}\n" for a, n in rows))
    return path


def _ledger(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def test_seeds_prevent_swallow(tmp_path):
    names = _owmap_csv(tmp_path / "names.csv")
    rows = read_names(names)
    seeds = _seeds(tmp_path / "seeds.csv", [(DO_EXIT, 1), (EXIT, 1), (EXIT_C, 0)])
    r, ledger, proj = _import(tmp_path, names, extra=["--seeds", str(seeds)])
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    assert "SEEDFUNCTIONS OK created=3 noreturn=2" in r.stderr

    funcs = {f["address"]: f for f in _export(tmp_path, proj)}
    for a in (DO_EXIT, EXIT_C):
        assert a in funcs, a  # the seeded starts analysis alone misses exist
        assert int(funcs[a]["body_size"]) > 1, funcs[a]  # analysis grew the dummy body
    # the routine before the seeded start ends before it
    assert funcs[EXIT]["body_max"] < DO_EXIT, funcs[EXIT]
    assert [funcs[a]["noreturn"] for a in (EXIT, DO_EXIT, EXIT_C)] == ["1", "1", "0"]
    led = _ledger(ledger)
    seed_led = [x for x in led if x["note"].startswith("seed")]
    name_led = [x for x in led if not x["note"].startswith("seed")]
    assert [(x["address"], x["created"], x["note"]) for x in seed_led] == [
        (DO_EXIT, "1", "seed: created, noreturn set"),
        (EXIT, "1", "seed: created, noreturn set"),
        (EXIT_C, "1", "seed: created")]
    # auto-analysis really ran after the seeds: every map function was found by analysis,
    # none had to be created by ApplyNames, and there are more functions than seeds
    assert len(name_led) == len(rows) and all(x["created"] == "0" for x in name_led)
    assert len(funcs) > len(rows) + 3
    for row in rows:
        assert funcs[row.address]["name"] == qualified(row)


def test_seed_covering_the_next_seed_is_skipped(tmp_path):
    """A seed whose first instruction covers the next seed (TP's `DB 0BAh` PChar entries)
    is skipped and ledgered; the covered seed is created. 0536 is MOV SP,0xe6 (3 bytes)."""
    names = tmp_path / "names.csv"
    write_names([], names)
    inside = "1000:0537"
    seeds = _seeds(tmp_path / "seeds.csv", [(DO_EXIT, 0), (inside, 0)])
    r, ledger, proj = _import(tmp_path, names, extra=["--seeds", str(seeds)])
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    assert "SEEDFUNCTIONS OK created=1 noreturn=0 covered=0" in r.stderr
    led = {x["address"]: x for x in _ledger(ledger)}
    assert led[DO_EXIT]["note"] == f"seed: skipped: first instruction (3 bytes) covers seed {inside}"
    assert led[inside]["created"] == "1"
    funcs = {f["address"] for f in _export(tmp_path, proj)}
    assert inside in funcs and DO_EXIT not in funcs


def test_ow_limit_case_covered_seed_is_rescued(tmp_path):
    """The OW limit case: flow from __do_exit_with_msg_ runs past INT 21h/4Ch into its
    copyright string and covers the __GETDS seed (0613) with an offcut instruction. Before
    coveredSeeds this left 0613 a one-byte dummy and failed the import; now the fall-through
    scan sees the cover, 0613 is disassembled first and becomes a real function."""
    names = _owmap_csv(tmp_path / "names.csv")
    seeds = _seeds(tmp_path / "seeds.csv", [(DO_EXIT, 1), ("1000:0613", 0)])
    r, ledger, proj = _import(tmp_path, names, extra=["--seeds", str(seeds)])
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    assert "SEEDFUNCTIONS OK created=2 noreturn=1 covered=1" in r.stderr
    led = {x["address"]: x for x in _ledger(ledger) if x["note"].startswith("seed")}
    assert led["1000:0613"]["note"].startswith("seed: created, disassembled first (instruction at ")
    assert f"in the fall-through from seed {DO_EXIT} covers it)" in led["1000:0613"]["note"]
    funcs = {f["address"]: f for f in _export(tmp_path, proj)}
    assert int(funcs["1000:0613"]["body_size"]) > 1


def test_seed_left_a_placeholder_fails_the_import(tmp_path):
    """A cover the fall-through scan cannot see: seed A JMPs to an instruction that covers
    seed B's start, so after analysis B is still a one-byte dummy. The post-analysis seed
    check must fail the import (rolled back) and name the seed; SeedFunctions' own sentinel
    cannot see it."""
    image = bytearray(0x80 - 32)
    image[0:5] = bytes([0xB8, 0x00, 0x4C, 0xCD, 0x21])
    image[0x20:0x27] = bytes([0xEB, 0x01, 0x90, 0xB8, 0x40, 0xC3, 0xC3])  # JMP 23; MOV covers 24
    exe = _mz(tmp_path / "JCOVER.EXE", bytes(image), 0x80)
    names = tmp_path / "names.csv"
    write_names([], names)
    seeds = _seeds(tmp_path / "seeds.csv", [("1000:0020", 0), ("1000:0024", 0)])
    r, ledger, proj = _import(tmp_path, names, exe=str(exe), extra=["--seeds", str(seeds)])
    assert r.returncode == 1, r.stdout[-3000:] + r.stderr[-3000:]
    log = Path(r.stderr.split("log kept at ")[1].split(";")[0])
    assert "SEEDFUNCTIONS OK created=2" in log.read_text()  # the pre-script was content
    assert "SEEDCHECK FAILED" in r.stderr
    assert "1000:0024" in r.stderr and "no instruction at entry" in r.stderr
    assert [p.name for p in proj.iterdir()] == [".proj.fidimport.lock"]
    assert not ledger.exists()


def test_seeds_outside_memory_fail_the_import(tmp_path):
    """Every seed skipped as not in initialized memory (e.g. wrong segment addresses):
    nothing was seeded, so the import must fail and roll back, not pass with seeds=0."""
    names = _owmap_csv(tmp_path / "names.csv")
    seeds = _seeds(tmp_path / "seeds.csv", [("2000:0000", 1), ("2000:0010", 0)])
    r, ledger, proj = _import(tmp_path, names, extra=["--seeds", str(seeds)])
    assert r.returncode == 1, r.stdout[-3000:] + r.stderr[-3000:]
    assert "SEEDCHECK FAILED" in r.stderr
    assert "2000:0000" in r.stderr and "not in initialized memory" in r.stderr
    assert [p.name for p in proj.iterdir()] == [".proj.fidimport.lock"]
    assert not ledger.exists()


def test_seeds_with_no_analysis_is_usage_error(tmp_path):
    names = _owmap_csv(tmp_path / "names.csv")
    seeds = _seeds(tmp_path / "seeds.csv", [(EXIT_C, 0)])
    r, ledger, proj = _import(tmp_path, names, extra=["--seeds", str(seeds), "--no-analysis"])
    assert r.returncode == 2, r.stderr
    assert "--seeds needs auto-analysis; it cannot be used with --no-analysis" in r.stderr
    assert not ledger.exists() and not any(proj.iterdir())


def test_bad_seeds_roll_back(tmp_path):
    names = _owmap_csv(tmp_path / "names.csv")
    bad = tmp_path / "seeds.csv"
    bad.write_text("addr,flag\n1000:0613,0\n")
    r, ledger, proj = _import(tmp_path, names, extra=["--seeds", str(bad)])
    assert r.returncode == 1, r.stdout[-2000:] + r.stderr[-2000:]
    assert "SEEDFUNCTIONS FAILED" in r.stderr
    assert [p.name for p in proj.iterdir()] == [".proj.fidimport.lock"]
    assert not ledger.exists()


TP70 = ROOT / "local" / "tp" / "70"
WORK70 = ROOT / "local" / "round1" / "work70"
SYSPAS = ROOT / "local" / "round1" / "rtl00" / "SYSTEM.PAS"


def test_real_tp70_seeds_stop_main_before_initturbo(tmp_path):
    """TP7 OVERLAP: unseeded, the main program's body runs past its final CALLF Halt and
    swallows InitTurbo (overlap report, Boundary artefacts). Seeded, InitTurbo is a function
    at 1140:0000, main ends before it, and every seed not shadow-skipped is a real function."""
    if not all(p.exists() for p in (WORK70 / "OVERLAP.EXE", WORK70 / "OVERLAP.MAP",
                                    TP70 / "TURBO.TPL", SYSPAS)):
        pytest.skip("Borland input absent")
    names, ents, seeds = tmp_path / "n.csv", tmp_path / "e.csv", tmp_path / "s.csv"
    r = subprocess.run(
        [str(ROOT / "scripts" / "tpnames"), "--exe", str(WORK70 / "OVERLAP.EXE"),
         "--map", str(WORK70 / "OVERLAP.MAP"), "--tpl", str(TP70 / "TURBO.TPL"),
         "--syspas", str(SYSPAS), "--int-dir", str(TP70), "--out", str(names),
         "--entries", str(ents), "--seeds", str(seeds)],
        capture_output=True, text=True, timeout=300)
    assert r.returncode == 0, r.stderr
    proj = tmp_path / "ghproj"
    proj.mkdir()
    ledger = tmp_path / "ledger.csv"
    r = subprocess.run(
        [str(FIDIMPORT), "--project", f"{proj}/proj", "--folder", "TP/70",
         "--exe", str(WORK70 / "OVERLAP.EXE"), "--names", str(names), "--ledger", str(ledger),
         "--seeds", str(seeds)], capture_output=True, text=True, timeout=900)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    out = tmp_path / "funcs.csv"
    r = subprocess.run(
        [str(HEADLESS), str(proj), "proj/TP/70", "-process", "OVERLAP.EXE", "-noanalysis",
         "-readOnly", "-scriptPath", str(SCRIPTS), "-postScript", "ExportFunctions.java",
         str(out)], capture_output=True, text=True, timeout=900)
    assert r.returncode == 0, r.stdout[-3000:]
    funcs = {f["address"]: f for f in csv.DictReader(out.open())}
    assert funcs["1140:0000"]["name"] == "System.InitTurbo"
    main = funcs["1000:13b9"]
    assert linear(main["body_max"]) < linear("1140:0000"), main  # ends before InitTurbo
    skipped = {x["address"] for x in _ledger(ledger) if x["note"].startswith("seed: skipped")}
    assert skipped == {"1140:05ec", "1140:0bdc", "1140:0db2"}  # the DB 0BAh PChar entries
    for row in csv.DictReader(seeds.open()):
        if row["address"] not in skipped:
            f = funcs.get(row["address"])
            assert f is not None and int(f["body_size"]) > 1, (row, f)
            assert f["noreturn"] == row["noreturn"], (row, f)
    assert len(funcs) > len(list(csv.DictReader(seeds.open())))
    # run-to-run stability against a previous seeded import, when one is kept
    kept = ROOT / "local" / "round1" / "seeds70" / "functions.csv"
    if kept.exists():
        assert out.read_text() == kept.read_text()


def _mz(path, image: bytes, total: int, minalloc=0x10, reloc=None):
    """A synthetic MZ (made-up code, not Borland's): 32-byte header, CS:IP 0000:0000, `total`
    file bytes declared through e_cp/e_cblp (e_cblp 0 = full last page), and at most one
    relocation `reloc` = (offset, segment), stored at 0x1C."""
    assert len(image) == total - 32
    hdr = struct.pack("<2s13H", b"MZ", total % 512, (total + 511) // 512, 1 if reloc else 0,
                      2, minalloc, 0xFFFF, 0, 0x100, 0, 0, 0, 0x1C, 0)
    tail = struct.pack("<2H", *reloc) if reloc else bytes(4)
    path.write_bytes(hdr + tail + image)
    return path


def test_mz_last_page_with_e_cblp_zero_is_loaded(tmp_path):
    """e_cblp == 0 means the last 512-byte page is full (DOS loads it). Ghidra's MzLoader
    computes (e_cp-1)*512 + e_cblp and so drops that page (measured: TP 6.0 PROBE87, TP 7.0
    PROBEOVR, 7.01 PROBEUNI). MzLastPage.java must initialize it from the file, ledgered,
    so a seed in the last page imports."""
    image = bytearray(1024 - 32)
    image[0:8] = bytes([0xE8, 0xBD, 0x03, 0xB8, 0x00, 0x4C, 0xCD, 0x21])  # CALL 03C0; exit
    image[0x3C0:0x3C4] = bytes([0xB8, 0x01, 0x00, 0xC3])                 # MOV AX,1; RET
    exe = _mz(tmp_path / "LASTPAGE.EXE", bytes(image), 1024)
    names = tmp_path / "names.csv"
    write_names([], names)
    seeds = _seeds(tmp_path / "seeds.csv", [("1000:03c0", 0)])
    r, ledger, proj = _import(tmp_path, names, exe=str(exe), extra=["--seeds", str(seeds)])
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    assert "MZLASTPAGE OK initialized=512 relocated=0" in r.stderr
    led = [x for x in _ledger(ledger) if x["note"].startswith("mz:")]
    assert [(x["address"], x["note"]) for x in led] == [
        ("1000:01e0", "mz: initialized 512 bytes 1000:01e0..1000:03df from file offset "
                      "0x200 (e_cblp=0: the last page is full)")]
    funcs = {f["address"]: f for f in _export(tmp_path, proj, prog="LASTPAGE.EXE")}
    assert int(funcs["1000:03c0"]["body_size"]) == 4


def test_mz_partial_last_page_is_left_alone(tmp_path):
    image = bytearray(0x260 - 32)
    image[0:5] = bytes([0xB8, 0x00, 0x4C, 0xCD, 0x21])
    exe = _mz(tmp_path / "PARTIAL.EXE", bytes(image), 0x260)
    names = tmp_path / "names.csv"
    write_names([], names)
    seeds = _seeds(tmp_path / "seeds.csv", [("1000:0000", 1)])
    r, ledger, proj = _import(tmp_path, names, exe=str(exe), extra=["--seeds", str(seeds)])
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    assert "MZLASTPAGE OK initialized=0 relocated=0" in r.stderr
    assert not [x for x in _ledger(ledger) if x["note"].startswith("mz:")]


def test_seed_covered_by_earlier_seeds_flow_wins(tmp_path):
    """TP 6.0 FRound (entry 26): FTrunc's 8087-emulator code (INT 35h + operand bytes) decodes
    as junk whose fall-through runs to a 5-byte JMP FAR covering FRound's start, so FRound
    was left a one-byte dummy. Here seed A's third instruction (MOV AX,imm16) covers seed B.
    The covered seed is disassembled first (restricted to its own slot), so it keeps its
    code; A's flow stops at the conflict."""
    image = bytearray(0x80 - 32)
    image[0:5] = bytes([0xB8, 0x00, 0x4C, 0xCD, 0x21])
    image[0x20:0x27] = bytes([0x90, 0x90, 0x90, 0xB8, 0x40, 0xC3, 0xC3])
    exe = _mz(tmp_path / "COVER.EXE", bytes(image), 0x80)
    names = tmp_path / "names.csv"
    write_names([], names)
    a, b = "1000:0020", "1000:0024"
    seeds = _seeds(tmp_path / "seeds.csv", [(a, 0), (b, 0)])
    r, ledger, proj = _import(tmp_path, names, exe=str(exe), extra=["--seeds", str(seeds)])
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    assert "SEEDFUNCTIONS OK created=2 noreturn=0 covered=1" in r.stderr
    led = {x["address"]: x for x in _ledger(ledger)}
    assert led[b]["note"] == ("seed: created, disassembled first (instruction at 1000:0023 "
                              "in the fall-through from seed 1000:0020 covers it)")
    funcs = {f["address"]: f for f in _export(tmp_path, proj, prog="COVER.EXE")}
    assert int(funcs[b]["body_size"]) == 2
    assert int(funcs[a]["body_size"]) == 3


def test_mz_last_page_relocations_are_applied(tmp_path):
    """A relocation in the dropped page: MzLoader's own write failed on uninitialized memory,
    so MzLastPage re-applies it as MzLoader does, (1000 + word). Measured on TP 7.0 PROBEOVR:
    two relocations in System entry 169 sat in the page."""
    image = bytearray(1024 - 32)
    image[0:5] = bytes([0xB8, 0x00, 0x4C, 0xCD, 0x21])
    image[0x50] = 0xCB                                                   # 0000:0050 RETF
    image[0x3C0:0x3C6] = bytes([0x9A, 0x50, 0x00, 0x00, 0x00, 0xCB])     # CALLF 0000:0050; RETF
    # (segment word 0: a nonzero one would make MzLoader cut a new segment block there)
    exe = _mz(tmp_path / "RELOC.EXE", bytes(image), 1024, reloc=(0x3C3, 0))
    names = tmp_path / "names.csv"
    write_names([], names)
    seeds = _seeds(tmp_path / "seeds.csv", [("1000:03c0", 0)])
    r, ledger, proj = _import(tmp_path, names, exe=str(exe), extra=["--seeds", str(seeds)])
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    assert "MZLASTPAGE OK initialized=512 relocated=1" in r.stderr
    led = [x["note"] for x in _ledger(ledger) if x["note"].startswith("mz: relocation")]
    assert led == ["mz: relocation applied at 1000:03c3: segment word 0x0000 + 1000 = 0x1000"]
    out = tmp_path / "h.csv"
    h = subprocess.run(
        [str(HEADLESS), str(proj), "proj/Lib/Ver/Variant", "-process", "RELOC.EXE", "-noanalysis",
         "-readOnly", "-scriptPath", str(SCRIPTS), "-postScript", "ExportRangeFidHashes.java",
         str(out), "103c0", "103c0"], capture_output=True, text=True, timeout=900)
    assert "EXPORTRANGEFIDHASHES OK n=1" in h.stdout + h.stderr
    with open(out, newline="") as f:
        row = next(csv.DictReader(f))
    assert row["bytes_hex"] == "9a50000010cb"  # the segment word now reads 0x1000
