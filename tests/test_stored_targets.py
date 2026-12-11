"""CreateTpStoredTargets.java: the consumer script that creates functions at stored far-pointer
targets and keeps only those Function ID matches. Ghidra-marked; they need the r8 combined
FidDb (local, not committed) and, for the probe test, the probe build."""
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
JAVA = ROOT / "ghidra_scripts" / "CreateTpStoredTargets.java"
FIDB = ROOT / "dist" / "r8" / "turbo-pascal-real-mode.fidb"
PROBE = ROOT / "local" / "build" / "60-1990" / "PROBEUNI" / "PROBEUNI.EXE"


def _prefs_guard():
    r = subprocess.run(["scripts/ghidra-headless", "--check-prefs"],
                       cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, "prefs guard: a user FidDb is registered:\n" + r.stdout


def _lines(text: str) -> list[str]:
    out = []
    for ln in text.splitlines():
        for key in ("TPSTORED\t", "CREATETPSTOREDTARGETS ", "PROBEAT "):
            i = ln.find(key)
            if i >= 0:
                s = ln[i:].rstrip().removesuffix(" (GhidraScript)").rstrip()
                if s not in out:
                    out.append(s)
    return out


def test_script_header_documents_its_sentinels_and_options():
    j = JAVA.read_text()
    header = j.split("//@category")[0]
    for s in ("CREATETPSTOREDTARGETS OK mode=", "CREATETPSTOREDTARGETS USAGE: ",
              "CREATETPSTOREDTARGETS FAILED: "):
        assert f'"{s}' in j and s.rstrip() in header, s
    for opt in ("--dry-run", "--fidb", "--no-calls", "--undo"):
        assert f'"{opt}"' in j and opt in header, opt
    assert 'TAG = "TP_STORED_TARGET"' in j and "TP_STORED_TARGET" in header


# a test-local script: print whether a function / an instruction is at each offset
PROBEAT_JAVA = """\
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

public class ProbeAt extends GhidraScript {
	@Override
	public void run() throws Exception {
		String[] a = getScriptArgs();
		String label = a[0];
		for (int i = 1; i < a.length; i++) {
			Address at = currentProgram.getMinAddress().add(Integer.parseInt(a[i], 16));
			println("PROBEAT " + label + " " + a[i] + " fn=" + (getFunctionAt(at) != null) +
				" insn=" + (getInstructionAt(at) != null));
		}
		Function f = getFunctionAt(currentProgram.getMinAddress());
		println("PROBEAT " + label + " functions=" +
			currentProgram.getFunctionManager().getFunctionCount() + " bookmarks=" +
			currentProgram.getBookmarkManager().getBookmarkCount() + " store_body=" +
			(f == null ? "-" : f.getBody().toString()));
	}
}
"""

# A raw image: code at 0 stores far pointers, then returns. Targets are 0140..01b0.
#   0000  MOV word [0100], 0140 ; MOV word [0102], CS   -> a pair: target 0140
#   000a  MOV word [0104], 0150 ; MOV word [0106], DS   -> segment half is not CS: none
#   0014  MOV AX, 0160 ; MOV DX, CS ; MOV [0108], AX ; MOV [010a], DX  -> via registers: 0160
#   0020  MOV word [010c], 0170 ; NOP ; MOV word [010e], CS  -> not consecutive: none
#   002b  MOV AX, 0180 ; INC EAX (66h) ; MOV DX, CS ; MOV [0110], AX ; MOV [0112], DX
#         -> the 32-bit write forgets AX: none
#   0039  MOV AX, 0190 ; STOSW ; MOV AX, CS ; STOSW      -> a STOSW pair: target 0190
#   0040  MOV AX, 01a0 ; STOSW ; NOP ; MOV AX, CS ; STOSW -> two instructions between: none
#   0048  MOV word ES:[0114], 01b0 ; MOV word [0116], CS -> different segments: none
#   0053  MOV DX, CS ; MOV AX, 01c0 ; STOSW ; XCHG AX, DX ; STOSW
#         -> the one instruction between leaves AX = CS but is not a MOV into AX: none
#   005b  RET
# Each target holds a few bytes that decode as code but match no library routine; 0160's
# runs into an invalid opcode, so its disassembly leaves a "Bad Instruction" bookmark.
CODE = bytes.fromhex(
    "c706000140018c0e0201"      # 0000
    "c706040150018c1e0601"      # 000a
    "b860018ccaa30801" "89160a01"  # 0014
    "c7060c017001908c0e0e01"    # 0020
    "b880016640" "8cca" "a31001" "89161201"  # 002b
    "b89001" "ab" "8cc8" "ab"   # 0039
    "b8a001" "ab" "90" "8cc8" "ab"  # 0040
    "26c7061401b001" "8c0e1601"  # 0048
    "8cca" "b8c001" "ab" "92" "ab"  # 0053
    "c3")                       # 005b
TARGETS = ("140", "150", "160", "170", "180", "190", "1a0", "1b0", "1c0")


def _image() -> bytes:
    img = bytearray(b"\x90" * 0x200)
    img[0:len(CODE)] = CODE
    for off in TARGETS:
        img[int(off, 16):int(off, 16) + 4] = bytes.fromhex("40404bc3")  # INC AX x2; DEC BX; RET
    img[0x160:0x164] = bytes.fromhex("40ffffc3")   # INC AX; an invalid opcode
    return bytes(img)


def _run(tmp_path: Path, *script_args: str, image: bytes | None = None) -> list[str]:
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "raw.bin").write_bytes(image or _image())
    (tmp_path / "ProbeAt.java").write_text(PROBEAT_JAVA)
    (tmp_path / "MkFn.java").write_text(
        "import ghidra.app.script.GhidraScript;\n"
        "public class MkFn extends GhidraScript {\n"
        "\t@Override\n\tpublic void run() throws Exception {\n"
        "\t\tdisassemble(currentProgram.getMinAddress());\n"
        "\t\tcreateFunction(currentProgram.getMinAddress(), \"T.Store\");\n"
        "\t}\n}\n")
    (tmp_path / "pm").mkdir()
    r = subprocess.run(
        [str(ROOT / "scripts/ghidra-headless"), str(tmp_path / "pm"), "p",
         "-import", str(tmp_path / "raw.bin"), "-loader", "BinaryLoader",
         "-processor", "x86:LE:16:Real Mode", "-noanalysis", "-deleteProject",
         "-scriptPath", f"{ROOT / 'ghidra_scripts'};{tmp_path}",
         "-postScript", "MkFn.java",
         "-postScript", "ProbeAt.java", "pre", *TARGETS,
         "-postScript", "CreateTpStoredTargets.java", *script_args,
         "-postScript", "ProbeAt.java", "post", *TARGETS],
        capture_output=True, text=True, timeout=600)
    _prefs_guard()
    return _lines(r.stdout + r.stderr)


def _bracket(got: list[str]):
    """Nothing is left behind: no function or instruction at any target, and the function
    count, the bookmark count and the storing function's body are as before."""
    for off in TARGETS:
        assert f"PROBEAT pre {off} fn=false insn=false" in got, got
        assert f"PROBEAT post {off} fn=false insn=false" in got, got
    pre = [x for x in got if x.startswith("PROBEAT pre functions=")]
    post = [x for x in got if x.startswith("PROBEAT post functions=")]
    assert len(pre) == 1 and len(post) == 1, got
    assert pre[0].removeprefix("PROBEAT pre ") == post[0].removeprefix("PROBEAT post "), got
    assert "functions=1 " in pre[0], got


@pytest.mark.ghidra
@pytest.mark.skipif(not FIDB.exists(), reason="dist/r8 FidDb absent")
def test_synthetic_stores_are_found_and_unmatched_targets_removed(tmp_path):
    _prefs_guard()
    got = _run(tmp_path / "a", "--fidb", str(FIDB))
    cands = sorted(x.split("\t")[1] for x in got if x.startswith("TPSTORED\t"))
    # only the three real pairs
    assert cands == ["0000:0140", "0000:0160", "0000:0190"], got
    assert all(x.split("\t")[3] == "removed" and x.endswith("no FID match")
               for x in got if x.startswith("TPSTORED\t")), got
    assert "CREATETPSTOREDTARGETS OK mode=apply candidates=3 created=3 kept=0 removed=3 " \
        "skipped=0 rounds=1" in got, got
    _bracket(got)   # includes the Bad Instruction bookmark 0160's disassembly made

    got = _run(tmp_path / "b", "--dry-run")        # no FidDb needed for a dry run
    assert [x.split("\t")[3] for x in got if x.startswith("TPSTORED\t")] == \
        ["would-create"] * 3, got
    assert "CREATETPSTOREDTARGETS OK mode=dry-run candidates=3 created=0 kept=0 removed=0 " \
        "skipped=0 rounds=1" in got, got
    _bracket(got)


@pytest.mark.ghidra
@pytest.mark.skipif(not FIDB.exists(), reason="dist/r8 FidDb absent")
def test_failure_after_creation_leaves_nothing(tmp_path):
    _prefs_guard()
    got = _run(tmp_path, "--fidb", str(FIDB), "--fail-after-create")
    assert any(x.startswith("CREATETPSTOREDTARGETS FAILED: ") and "--fail-after-create" in x
               for x in got), got
    assert not any(x.startswith("CREATETPSTOREDTARGETS OK") for x in got), got
    _bracket(got)


@pytest.mark.ghidra
@pytest.mark.skipif(not FIDB.exists(), reason="dist/r8 FidDb absent")
def test_cancel_after_creation_leaves_nothing(tmp_path):
    """A cancel after the round's tentative functions exist: the cleanup must not use the
    (cancelled) script monitor, or the disassembled code stays behind."""
    _prefs_guard()
    got = _run(tmp_path, "--fidb", str(FIDB), "--cancel-after-create")
    assert any(x.startswith("CREATETPSTOREDTARGETS FAILED: ") and "ancel" in x
               for x in got), got
    assert not any(x.startswith("CREATETPSTOREDTARGETS OK") for x in got), got
    _bracket(got)


@pytest.mark.ghidra
def test_bad_arguments_change_nothing(tmp_path):
    _prefs_guard()
    got = _run(tmp_path, "--bogus")
    assert any(x.startswith("CREATETPSTOREDTARGETS USAGE: unknown argument --bogus")
               for x in got), got
    got = _run(tmp_path / "u", "--undo", "--dry-run")
    assert "CREATETPSTOREDTARGETS USAGE: --undo takes no other argument" in got, got


@pytest.mark.ghidra
@pytest.mark.skipif(not (FIDB.exists() and PROBE.exists()), reason="r8 FidDb or probe absent")
def test_probe_keeps_the_file_routines_and_is_idempotent_and_undoable(tmp_path):
    """6.0 (1990) PROBEUNI imported fresh (auto-analysis, no names, no seeds): the script
    keeps the text-file and Crt driver routines FID names; it removes the 6.0 HeapFailure
    target (too small for a record) and CrtReturn (no record). A second run keeps nothing new;
    --undo removes exactly the kept functions."""
    _prefs_guard()
    (tmp_path / "pm").mkdir()
    r = subprocess.run(
        [str(ROOT / "scripts/ghidra-headless"), str(tmp_path / "pm"), "p",
         "-import", str(PROBE), "-processor", "x86:LE:16:Real Mode", "-deleteProject",
         "-scriptPath", str(ROOT / "ghidra_scripts"),
         "-preScript", "MzLastPage.java", str(PROBE), str(tmp_path / "mz.csv"),
         "-postScript", "CreateTpStoredTargets.java", "--fidb", str(FIDB),
         "-postScript", "CreateTpStoredTargets.java", "--fidb", str(FIDB),
         "-postScript", "CreateTpStoredTargets.java", "--undo"],
        capture_output=True, text=True, timeout=1200)
    _prefs_guard()
    got = _lines(r.stdout + r.stderr)
    kept = {x.split("\t")[4] for x in got if x.startswith("TPSTORED\t") and
            x.split("\t")[3] == "kept"}
    assert {"System.FileOpen", "System.FileAppend", "System.FileRead", "System.FileWrite",
            "System.FileWrDev", "Crt.CrtOpen", "Crt.CrtWrite"} <= kept, got
    sentinels = [x for x in got if x.startswith("CREATETPSTOREDTARGETS OK")]
    assert len(sentinels) == 3, got
    first = dict(kv.split("=") for kv in sentinels[0].split()[2:])
    second = dict(kv.split("=") for kv in sentinels[1].split()[2:])
    assert int(first["kept"]) == len(kept) and int(first["removed"]) >= 2, sentinels
    assert second["kept"] == "0", sentinels                 # idempotent: nothing new kept
    assert sentinels[2] == f"CREATETPSTOREDTARGETS OK mode=undo removed={len(kept)}", sentinels


# Set-vector candidates (derived-names work): PUSH CS; POP DS; MOV DX,0140h; MOV AX,2524h;
# INT 21h; RET hands 0140 to DOS as the 24h handler. With DS loaded from a value that is not
# this segment (MOV AX,1234h; MOV DS,AX: DX points into data), there is no candidate.
SETVEC_CODE = bytes.fromhex("0e1f" "ba4001" "b82425" "cd21" "c3")
SETVEC_DS_DATA = bytes.fromhex("b83412" "8ed8" "ba4001" "b82425" "cd21" "c3")


def _setvec_image(code: bytes) -> bytes:
    img = bytearray(b"\x90" * 0x200)
    img[0:len(code)] = code
    img[0x140:0x144] = bytes.fromhex("40404bc3")
    return bytes(img)


@pytest.mark.ghidra
def test_createstored_finds_setvec_candidate(tmp_path):
    _prefs_guard()
    got = _run(tmp_path, "--dry-run", image=_setvec_image(SETVEC_CODE))
    assert [x for x in got if x.startswith("TPSTORED\t")] == [
        "TPSTORED\t0000:0140\tsetvec\twould-create\tvector 24h"], got
    assert "CREATETPSTOREDTARGETS OK mode=dry-run candidates=1 created=0 kept=0 removed=0 " \
        "skipped=0 rounds=1" in got, got


@pytest.mark.ghidra
def test_createstored_ignores_setvec_with_ds_data(tmp_path):
    _prefs_guard()
    got = _run(tmp_path, "--dry-run", image=_setvec_image(SETVEC_DS_DATA))
    assert not [x for x in got if x.startswith("TPSTORED\t")], got
    assert "CREATETPSTOREDTARGETS OK mode=dry-run candidates=0 created=0 kept=0 removed=0 " \
        "skipped=0 rounds=0" in got, got


@pytest.mark.ghidra
def test_createstored_setvec_gap_forgets_registers(tmp_path):
    """The gap reproduction (see tests/test_derived_apply.py GAP_SETVEC): AX = 2524h set
    before a JMP over an undisassembled byte is not known at the INT: no candidate."""
    _prefs_guard()
    code = bytes.fromhex("b82425" "eb01" "ff" "0e1f" "ba4001" "cd21" "c3")
    got = _run(tmp_path, "--dry-run", image=_setvec_image(code))
    assert not [x for x in got if x.startswith("TPSTORED\t")], got
    assert "CREATETPSTOREDTARGETS OK mode=dry-run candidates=0 created=0 kept=0 removed=0 " \
        "skipped=0 rounds=0" in got, got
