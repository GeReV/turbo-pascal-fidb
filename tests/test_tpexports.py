"""scripts/tpexports and ExportFarCalls.java on {$N+} code; the re-tier's reviewed-name rule.

The Ghidra test is slow: run with `uv run pytest -m ghidra`."""
import csv
import struct
import subprocess
from pathlib import Path

import pytest

from tpfidb.tiers import SlotEvidence, TierRow, assign_tiers, hand_names, HandRow, REVIEWED

ROOT = Path(__file__).resolve().parent.parent
TPEXPORTS = ROOT / "scripts" / "tpexports"
FIDIMPORT = ROOT / "scripts" / "fidimport"
HEADLESS = ROOT / "scripts" / "ghidra-headless"
SCRIPTS = ROOT / "ghidra_scripts"


def _run(cmd, timeout=900):
    return subprocess.run([str(c) for c in cmd], capture_output=True, text=True,
                          timeout=timeout)


# --- tpexports usage ------------------------------------------------------------------------

def test_tpexports_usage_exit_2():
    r = _run([TPEXPORTS])
    assert r.returncode == 2 and "Usage:" in r.stderr
    r = _run([TPEXPORTS, "80"])
    assert r.returncode == 2 and "unknown slug: 80" in r.stderr
    r = _run([TPEXPORTS, "60-1990", "70"])
    assert r.returncode == 2
    r = _run([TPEXPORTS, "--help"])
    assert r.returncode == 0 and r.stdout.startswith("tpexports — ")
    assert "--work DIR" in r.stdout and "local/r7/tiers/SLUG" in r.stdout
    r = _run([TPEXPORTS, "70", "--work"])
    assert r.returncode == 2 and "--work needs a directory" in r.stderr


def _scratch_tree(tmp_path: Path) -> Path:
    """A copy of tpexports and ghidra-headless in a scratch tree, with one probe directory
    of local/build/70 that lacks NAMES.csv: the run stops before any Ghidra launch."""
    import shutil
    (tmp_path / "scripts").mkdir()
    for s in (TPEXPORTS, HEADLESS):
        shutil.copy(s, tmp_path / "scripts" / s.name)
    probe = tmp_path / "local" / "build" / "70" / "PROBE"
    probe.mkdir(parents=True)
    (probe / "PROBE.EXE").write_bytes(b"MZ")
    (probe / "PROBE.MAP").write_text("synthetic\n")
    return tmp_path


def test_tpexports_work_option(tmp_path):
    """--work DIR is the scratch project, created there; the default local/r7/tiers/SLUG is
    then left alone. A DIR holding or inside the probe tree is refused with exit 2."""
    tree = _scratch_tree(tmp_path)
    script = tree / "scripts" / "tpexports"
    env_run = lambda *a: subprocess.run([str(script), *map(str, a)], capture_output=True,
                                        text=True, timeout=120)
    work = tmp_path / "round5" / "tiers-70"
    r = env_run("70", "--work", work)
    assert r.returncode == 1 and "missing NAMES.csv" in r.stderr, (r.stdout, r.stderr)
    assert work.is_dir()
    assert not (tree / "local" / "r7").exists()
    # the default
    r = env_run("70")
    assert r.returncode == 1 and (tree / "local" / "r7" / "tiers" / "70").is_dir(), r.stderr
    # never the probe tree, a directory holding it, or a path inside it
    for bad in (tree / "local", tree / "local" / "build" / "70",
                tree / "local" / "build" / "70" / "PROBE"):
        r = env_run("--work", bad, "70")
        assert r.returncode == 2 and "probe builds" in r.stderr, (bad, r.stderr)
    assert (tree / "local" / "build" / "70" / "PROBE" / "PROBE.EXE").exists()


# --- ExportFarCalls after an 8087-emulator sequence ----------------------------------------

def _mz(path: Path, image: bytes, relocs: list[tuple[int, int]]) -> Path:
    """A synthetic MZ (our own bytes, not Borland's): 48-byte header holding `relocs`
    (offset, segment) at 0x1C, CS:IP 0000:0000, SS:SP 0000:0100 past the image."""
    assert len(relocs) <= 5
    hdr_size = 0x30
    total = hdr_size + len(image)
    hdr = struct.pack("<2s13H", b"MZ", total % 512, (total + 511) // 512, len(relocs),
                      hdr_size // 16, 0x30, 0xFFFF, 0x20, 0x100, 0, 0, 0, 0x1C, 0)
    table = b"".join(struct.pack("<2H", off, seg) for off, seg in relocs)
    hdr = hdr + table
    hdr += bytes(hdr_size - len(hdr))
    path.write_bytes(hdr + image)
    return path


@pytest.mark.ghidra
def test_export_far_calls_after_emulator_sequence(tmp_path):
    """Hand-assembled program (made-up code). Own code at 0000:0000, a two-routine "System"
    segment at paragraph 10h (Ghidra 1010:0000, linear 10100..1010f):

      0000  55 / 89 E5            prologue
      0003  9A 00 00 10 00        far call 0010:0000          (decoded normally)
      0008  CD 3B 3E 50 00        emulator escape: INT 3Bh = ESC DFh, ModRM 3Eh (/7, disp16
                                  0050h), i.e. an emulated 64-bit integer store
      000D  9A 04 00 10 00        far call 0010:0004
      0012  CD 3D                 emulator FWAIT
      0014  5D / CB               epilogue, far return
      0020  31 C0 / CB            a second (seeded) routine with no emulator code
      0023  9A 08 00 10 00        far call 0010:0008 that nothing reaches (never decoded)
      0100  31 C0 / CB            "System" routine A: zero AX, far return
      0104  31 C0 / CB            "System" routine B: the same

    Ghidra decodes the escape's ModRM and displacement as instructions: 3E 50 is one, then
    the 00 at 000C takes the far call's 9A as its ModRM (mod 10, disp16), so the call at 000D
    is swallowed and never decoded. The fixed export recovers it from its MZ relocation. The
    unreached call at 0023 is undecoded too, but no emulator escape precedes it in its
    routine, so it stays out (counted `skipped`)."""
    image = bytearray(0x110)
    code = bytes([0x55, 0x89, 0xE5,
                  0x9A, 0x00, 0x00, 0x10, 0x00,
                  0xCD, 0x3B, 0x3E, 0x50, 0x00,
                  0x9A, 0x04, 0x00, 0x10, 0x00,
                  0xCD, 0x3D,
                  0x5D, 0xCB])
    image[0:len(code)] = code
    image[0x20:0x28] = bytes([0x31, 0xC0, 0xCB, 0x9A, 0x08, 0x00, 0x10, 0x00])
    image[0x100:0x103] = bytes([0x31, 0xC0, 0xCB])
    image[0x104:0x107] = bytes([0x31, 0xC0, 0xCB])
    exe = _mz(tmp_path / "EMUCALL.EXE", bytes(image), [(0x0006, 0), (0x0010, 0), (0x0026, 0)])
    names = tmp_path / "names.csv"
    names.write_text("address,name,unit,source\n")
    seeds = tmp_path / "seeds.csv"
    seeds.write_text("address,noreturn\n1000:0000,0\n1000:0020,0\n1010:0000,0\n1010:0004,0\n")
    proj = tmp_path / "ghproj"
    proj.mkdir()
    r = _run([FIDIMPORT, "--project", f"{proj}/p", "--folder", "/EMU", "--exe", exe,
              "--names", names, "--seeds", seeds, "--ledger", tmp_path / "led.csv"])
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-3000:]
    out = tmp_path / "FARCALLS.csv"
    r = _run([HEADLESS, proj, "p/EMU", "-process", "EMUCALL.EXE", "-readOnly", "-noanalysis",
              "-scriptPath", SCRIPTS, "-postScript", "ExportFarCalls.java", out,
              "10100", "1010f"])
    log = r.stdout + r.stderr
    assert "EXPORTFARCALLS OK functions=2 calls=2 recovered=1 skipped=1 unowned=0" in log, log[-3000:]
    rows = list(csv.DictReader(out.open(newline="")))
    assert [(x["caller_entry"], x["seq"], x["target_linear"]) for x in rows] == [
        ("1000:0000", "0", "10100"), ("1000:0000", "1", "10104"), ("1000:0020", "", "")]


# --- re-tier: a reviewed hand name is never overridden ---------------------------------------

def test_retier_never_overrides_reviewed_name():
    """A fixed FARCALLS export can give a hand-named entry call-site evidence (6.0 27, 89, 94
    gain `same-slot` evidence). The reviewed hand name must stay, whatever tier the evidence
    alone would give and whatever name 7.x has at that index; a `pending` row names nothing,
    so there the evidence decides."""
    rows = {27: HandRow("Reviewed27", "ev", REVIEWED),
            89: HandRow("Pending89", "ev", "pending")}
    hand = hand_names(rows)
    entries6 = {27: "2000:0010", 89: "2000:0020", 94: "2000:0030"}
    names7 = {27: "Seven27", 89: "Seven89", 94: "Seven94"}
    ev = {k: SlotEvidence(agree=3) for k in entries6}
    got = {t.index: t for t in assign_tiers(
        entries6, exact={27}, hashes6={27: frozenset({"h"})}, hashes7={27: frozenset({"h"})},
        names7=names7, evidence=ev, hand=hand)}
    assert got[27] == TierRow(27, "2000:0010", "Reviewed27", "hand")
    assert got[89] == TierRow(89, "2000:0020", "Seven89", "same-slot")
    assert got[94] == TierRow(94, "2000:0030", "Seven94", "same-slot")
