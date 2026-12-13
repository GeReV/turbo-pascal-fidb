"""Headless Ghidra import + name apply. Slow: run with `uv run pytest -m ghidra`."""
import csv
import struct
import subprocess
from pathlib import Path

import pytest

from tpfidb.names import NameRow, qualified, read_names, write_names
from tpfidb.validate import linear

ROOT = Path(__file__).resolve().parent.parent
FIDIMPORT = ROOT / "scripts" / "fidimport"
HEADLESS = ROOT / "scripts" / "ghidra-headless"
SCRIPTS = ROOT / "ghidra_scripts"

pytestmark = pytest.mark.ghidra


def _import(tmp_path, names_csv, exe, name="proj", extra=(), ledger=None,
            folder="Lib/Ver/Variant"):
    proj = tmp_path / "ghproj"
    proj.mkdir(exist_ok=True)
    ledger = ledger or tmp_path / f"{name}-ledger.csv"
    r = subprocess.run(
        [str(FIDIMPORT), "--project", f"{proj}/{name}", "--folder", folder,
         "--exe", str(exe), "--names", str(names_csv), "--ledger", str(ledger), *extra],
        capture_output=True, text=True, timeout=900,
    )
    return r, ledger, proj


# --- seeds (Task 7) ------------------------------------------------------------------------
# PROBE.EXE's C runtime, from PROBE.MAP: __exit_ (0519) falls through into
# __do_exit_with_msg_ (0536), which ends in the DOS terminate call (function 4Ch). exit_ (077e) does its
# cleanup and JMPs to __exit_. Auto-analysis alone makes 0519 one 258-byte body running over
# 0536, and finds no function at 0536 or 077e (baseline measured 2026-12-08).
def _seeds(path, rows):
    path.write_text("address,noreturn\n" + "".join(f"{a},{n}\n" for a, n in rows))
    return path


def _ledger(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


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


TP70 = ROOT / "local" / "tp" / "70"
WORK70 = ROOT / "local" / "round1" / "work70"
SYSPAS = ROOT / "local" / "round1" / "rtl00" / "SYSTEM.PAS"


def test_real_tp70_seeds_stop_main_before_initturbo(tmp_path):
    """TP7 OVERLAP: unseeded, the main program's body runs past its final CALLF Halt and
    swallows InitTurbo. Seeded, the import succeeds and exactly the three `DB 0BAh` PChar
    seeds are shadow-skipped."""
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
    skipped = {x["address"] for x in _ledger(ledger) if x["note"].startswith("seed: skipped")}
    assert skipped == {"1140:05ec", "1140:0bdc", "1140:0db2"}  # the DB 0BAh PChar entries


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
