"""CreateTpStoredTargets.java: the consumer script that creates functions at stored far-pointer
targets and keeps only those Function ID matches. Ghidra-marked; they need the r8 combined
FidDb (local, not committed) and, for the probe test, the probe build."""
import os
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
        "skipped=0 rounds=1 farcall_candidates=0 farcall_kept=0 farcall_removed=0 farcall_deferred=0" in got, got
    _bracket(got)   # includes the Bad Instruction bookmark 0160's disassembly made

    got = _run(tmp_path / "b", "--dry-run")        # no FidDb needed for a dry run
    assert [x.split("\t")[3] for x in got if x.startswith("TPSTORED\t")] == \
        ["would-create"] * 3, got
    assert "CREATETPSTOREDTARGETS OK mode=dry-run candidates=3 created=0 kept=0 removed=0 " \
        "skipped=0 rounds=1 farcall_candidates=0 farcall_kept=0 farcall_removed=0 farcall_deferred=0" in got, got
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
    assert sentinels[2] == (f"CREATETPSTOREDTARGETS OK mode=undo removed={len(kept)} "
                            "farcall_restored=0"), sentinels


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
        "skipped=0 rounds=1 farcall_candidates=0 farcall_kept=0 farcall_removed=0 farcall_deferred=0" in got, got


@pytest.mark.ghidra
def test_createstored_ignores_setvec_with_ds_data(tmp_path):
    _prefs_guard()
    got = _run(tmp_path, "--dry-run", image=_setvec_image(SETVEC_DS_DATA))
    assert not [x for x in got if x.startswith("TPSTORED\t")], got
    assert "CREATETPSTOREDTARGETS OK mode=dry-run candidates=0 created=0 kept=0 removed=0 " \
        "skipped=0 rounds=0 farcall_candidates=0 farcall_kept=0 farcall_removed=0 farcall_deferred=0" in got, got


@pytest.mark.ghidra
def test_createstored_setvec_gap_forgets_registers(tmp_path):
    """The gap reproduction (see tests/test_derived_apply.py GAP_SETVEC): AX = 2524h set
    before a JMP over an undisassembled byte is not known at the INT: no candidate."""
    _prefs_guard()
    code = bytes.fromhex("b82425" "eb01" "ff" "0e1f" "ba4001" "cd21" "c3")
    got = _run(tmp_path, "--dry-run", image=_setvec_image(code))
    assert not [x for x in got if x.startswith("TPSTORED\t")], got
    assert "CREATETPSTOREDTARGETS OK mode=dry-run candidates=0 created=0 kept=0 removed=0 " \
        "skipped=0 rounds=0 farcall_candidates=0 farcall_kept=0 farcall_removed=0 farcall_deferred=0" in got, got


# --- farcall split candidates (InitTurbo inside entry; reports/initturbo-split.md) ---------

FIDB9 = ROOT / "dist" / "r9" / "turbo-pascal-real-mode.fidb"

# test-local setup: optionally split the raw block at 0100 (a block boundary), add MZ-style
# relocation entries on the given far-call segment words, disassemble from 0 and create the
# given functions (fn=offset:name, in order, each disassembled at its entry first)
FARSETUP_JAVA = """\
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.reloc.Relocation.Status;

public class FarSetup extends GhidraScript {
	@Override
	public void run() throws Exception {
		Address base = currentProgram.getMinAddress();
		Memory mem = currentProgram.getMemory();
		for (String a : getScriptArgs()) {
			if (a.equals("split")) {
				mem.split(mem.getBlock(base), base.add(0x100));
			}
			else if (a.startsWith("reloc=")) {
				Address at = base.add(Integer.parseInt(a.substring(6), 16));
				currentProgram.getRelocationTable().add(at, Status.APPLIED, 0, new long[0],
					getBytes(at, 2), null);
			}
		}
		disassemble(base);
		for (String a : getScriptArgs()) {
			if (a.startsWith("fn=")) {
				String[] kv = a.substring(3).split(":");
				Address at = base.add(Integer.parseInt(kv[0], 16));
				disassemble(at);
				createFunction(at, kv[1]);
			}
		}
		println("FARSETUP blocks=" + mem.getBlocks().length);
	}
}
"""

# test-local: remove the function at the given offset (a split function deleted by hand)
RMFN_JAVA = """\
import ghidra.app.script.GhidraScript;

public class RmFn extends GhidraScript {
	@Override
	public void run() throws Exception {
		removeFunctionAt(currentProgram.getMinAddress().add(
			Integer.parseInt(getScriptArgs()[0], 16)));
	}
}
"""

# test-local snapshot, each line prefixed "SNAP <label>": every instruction and defined data,
# bookmark, reference, function-scoped symbol, function (entry, name, body, tags) with its
# signature, and user property map. Segmented addresses print as 5-digit linear hex: Ghidra
# may print one instruction as seg 1000 or as its block's segment, depending on what it has
# cached, and the program is the same either way.
SNAP_JAVA = """\
import java.util.*;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;

public class Snap extends GhidraScript {
	static String c(Address a) {
		return a instanceof SegmentedAddress ? String.format("%05x", a.getOffset()) :
			a.toString();
	}

	static String set(AddressSetView v) {
		StringJoiner j = new StringJoiner(",");
		for (AddressRange r : v) {
			j.add(c(r.getMinAddress()) + "-" + c(r.getMaxAddress()));
		}
		return j.toString();
	}

	@Override
	public void run() throws Exception {
		String p = "SNAP " + getScriptArgs()[0] + " ";
		for (CodeUnit cu : currentProgram.getListing().getCodeUnits(true)) {
			if (cu instanceof Instruction || ((Data) cu).isDefined()) {
				println(p + "CU " + c(cu.getMinAddress()) + " " + cu.getLength() + " " + cu);
			}
		}
		Iterator<Bookmark> it = currentProgram.getBookmarkManager().getBookmarksIterator();
		while (it.hasNext()) {
			Bookmark b = it.next();
			println(p + "BM " + c(b.getAddress()) + " " + b.getTypeString() + " " +
				b.getCategory() + " " + b.getComment());
		}
		ReferenceManager rm = currentProgram.getReferenceManager();
		for (Address from : rm.getReferenceSourceIterator(currentProgram.getMemory(), true)) {
			for (Reference r : rm.getReferencesFrom(from)) {
				println(p + "REF " + c(from) + " " + c(r.getToAddress()) + " " +
					r.getReferenceType() + " op" + r.getOperandIndex() + " " + r.getSource() +
					(r.isPrimary() ? " primary" : ""));
			}
		}
		for (Symbol s : currentProgram.getSymbolTable().getAllSymbols(true)) {
			if (s.getParentNamespace() instanceof Function) {
				println(p + "SYM " + c(s.getAddress()) + " " + s.getName(true) + " " +
					s.getSymbolType() + " " + s.getSource());
			}
		}
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			List<String> tags = new ArrayList<>();
			for (FunctionTag t : f.getTags()) {
				tags.add(t.getName());
			}
			Collections.sort(tags);
			println(p + "FN " + c(f.getEntryPoint()) + " " + f.getName() + " " +
				set(f.getBody()) + " " + tags);
			println(p + "SIG " + c(f.getEntryPoint()) + " " +
				f.getSignature().getPrototypeString() + " cc=" + f.getCallingConventionName());
		}
		Iterator<String> pm = currentProgram.getUsrPropertyManager().propertyManagers();
		while (pm.hasNext()) {
			println(p + "PM " + pm.next());
		}
		println(p + "END");
	}
}
"""

# A: entry 0000 far-calls 0010:0000 (= linear 0100, the second block's start) and a stand-in
# Halt at 0010:0040, then filler (alternating one-byte register increments and decrements,
# so Ghidra's repeated-instruction limit does not stop the flow) and 9 zero bytes (odd
# padding) up to 0100. The last zero byte starts a 4-byte junk instruction that swallows the
# 3-byte first instruction at 0100, as in the MISS probes. The routine at 0100 matches no
# library record.
FAR_MAIN = bytes.fromhex("9a00001000" "9a40001000" "90")
FAR_TARGET = bytes.fromhex("ba3412" "8eda" "40404b" "cb")


def _far_image(target: bytes = FAR_TARGET) -> bytes:
    img = bytearray(0x200)
    img[0:len(FAR_MAIN)] = FAR_MAIN
    for i in range(len(FAR_MAIN), 0xf7):
        img[i] = 0x40 if i % 2 else 0x48
    img[0x100:0x100 + len(target)] = target
    img[0x140] = 0xcb
    return bytes(img)


# A2: the shape seen in 6.0 PROBETVX (Memory.SetMemTop after the main segment): the routine
# at 0100 starts with a one-byte and a two-byte instruction, so the 3-byte junk instruction
# at 00ff ends inside the second one and the junk flow goes on (a 2-, a 1- and a 1-byte
# instruction) until it falls back in step at 0106. Clearing the straddler alone leaves the
# junk at 0102-0105; the split's disassembly runs into it, and the split is too short to
# match. Its restore must still be exact.
FAR_TARGET_RUNON = bytes.fromhex("55" "89e5" "8b5e06" "83c302" "5d" "cb")


STRADDLE = ("split", "reloc=3", "reloc=8", "fn=0:T.Main", "fn=140:T.Halt")
SAME_BLOCK = ("reloc=3", "reloc=8", "fn=0:T.Main", "fn=140:T.Halt")

# C: entry 0000 far-calls 0000:0010, which its own flow reaches through NOPs: the target is
# an instruction start inside T.Main's body.
PLAIN_IMAGE = bytes.fromhex("9a10000000" + "90" * 11 + "40404bc3").ljust(0x200, b"\0")
PLAIN = ("reloc=3", "fn=0:T.Main")

# D: two targets in one function. Entry 0000 far-calls 0000:000e and 0000:0014; a
# conditional jump reaches 000e and an unconditional one 0014, each a 3-byte routine ending
# in a return, so both lie in T.Main's body and each split takes only its own routine.
TWO_IMAGE = bytes.fromhex("9a0e000000" "9a14000000" "7402" "eb06" "404bc3" "909090"
                          "404bc3").ljust(0x200, b"\0")
TWO = ("reloc=3", "reloc=8", "fn=0:T.Main")

# E: the target 0010 jumps into the middle of another function T.H (003c-0040): the split's
# body would overlap T.H, so no split is made.
OVL_IMAGE = bytearray(bytes.fromhex("9a10000000" + "90" * 11 + "eb2e").ljust(0x200, b"\0"))
OVL_IMAGE[0x3c:0x41] = bytes.fromhex("90909090c3")
OVL_IMAGE = bytes(OVL_IMAGE)
OVL = ("reloc=3", "fn=0:T.Main", "fn=3c:T.H")


def _far_run(tmp_path: Path, image: bytes, setup: tuple, *runs: tuple,
             hooks: bool = True) -> tuple:
    """Import the raw image, set it up, snapshot `pre`, then for each run a
    CreateTpStoredTargets with those arguments (or, when the run's first item names a
    .java, that script) and a snapshot `run<i>`. Returns the sentinel/TPSTORED lines and the
    snapshots by label. TPFIDB_TEST_HOOKS=1 is set unless hooks is False."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "raw.bin").write_bytes(image)
    (tmp_path / "FarSetup.java").write_text(FARSETUP_JAVA)
    (tmp_path / "Snap.java").write_text(SNAP_JAVA)
    (tmp_path / "RmFn.java").write_text(RMFN_JAVA)
    (tmp_path / "pm").mkdir()
    args = [str(ROOT / "scripts/ghidra-headless"), str(tmp_path / "pm"), "p",
            "-import", str(tmp_path / "raw.bin"), "-loader", "BinaryLoader",
            "-processor", "x86:LE:16:Real Mode", "-noanalysis", "-deleteProject",
            "-scriptPath", f"{ROOT / 'ghidra_scripts'};{tmp_path}",
            "-postScript", "FarSetup.java", *setup, "-postScript", "Snap.java", "pre"]
    for i, run in enumerate(runs):
        if run and run[0].endswith(".java"):
            args += ["-postScript", *run]
        else:
            args += ["-postScript", "CreateTpStoredTargets.java", *run]
        args += ["-postScript", "Snap.java", f"run{i}"]
    env = dict(os.environ)
    env.pop("TPFIDB_TEST_HOOKS", None)
    if hooks:
        env["TPFIDB_TEST_HOOKS"] = "1"
    r = subprocess.run(args, capture_output=True, text=True, timeout=900, env=env)
    _prefs_guard()
    out = r.stdout + r.stderr
    snaps = _snaps(out)
    for label in ["pre"] + [f"run{i}" for i in range(len(runs))]:
        assert snaps.get(label, [])[-1:] == ["END"], (label, out[-3000:])
    return _lines(out), snaps


def _snaps(out: str) -> dict[str, list[str]]:
    snaps: dict[str, list[str]] = {}
    for ln in out.splitlines():
        i = ln.find("SNAP ")
        if i >= 0:
            s = ln[i:].rstrip().removesuffix(" (GhidraScript)").rstrip()
            label, rest = s[5:].split(" ", 1)
            snaps.setdefault(label, []).append(rest)
    return snaps


def _same(a: list[str], b: list[str]) -> tuple:
    """An assertion message: what differs between two snapshots."""
    return sorted(set(a) - set(b))[:20], sorted(set(b) - set(a))[:20]


def _fn(snap: list[str], at: str) -> list[str]:
    return [x for x in snap if x.startswith(f"FN {at} ")]


def _straddle_in(snap: list[str]) -> bool:
    """The setup made the junk: a 4-byte instruction at 00ff and a conflict error at 0100."""
    return any(x.startswith("CU 000ff 4 ") for x in snap) and \
        any(x.startswith("BM 00100 Error Bad Instruction") and "conflicting" in x
            for x in snap)


def _sentinel(got: list[str], i: int = 0) -> dict:
    s = [x for x in got if x.startswith("CREATETPSTOREDTARGETS OK")]
    assert len(s) > i, got
    return dict(kv.split("=") for kv in s[i].split()[2:])


def _farcall_lines(got: list[str]) -> list[list[str]]:
    return [x.split("\t") for x in got if x.startswith("TPSTORED\t") and "\tfarcall\t" in x]


def _far_counts(got: list[str], i: int = 0) -> tuple:
    s = _sentinel(got, i)
    return s["farcall_candidates"], s["farcall_kept"], s["farcall_removed"]


needs_r9 = pytest.mark.skipif(not FIDB9.exists(), reason="dist/r9 FidDb absent")


@pytest.mark.ghidra
@needs_r9
def test_farcall_split_not_kept_restores_body(tmp_path):
    _prefs_guard()
    got, snaps = _far_run(tmp_path, PLAIN_IMAGE, PLAIN, ("--fidb", str(FIDB9)))
    assert [x[1:4] for x in _farcall_lines(got)] == [["0000:0010", "farcall", "removed"]], got
    assert _far_counts(got) == ("1", "0", "1"), got
    assert _fn(snaps["pre"], "00000") == ["FN 00000 T.Main 00000-00013 []"], snaps["pre"]
    assert snaps["run0"] == snaps["pre"], _same(snaps["pre"], snaps["run0"])


@pytest.mark.ghidra
@needs_r9
def test_farcall_straddle_not_kept_restores_everything(tmp_path):
    _prefs_guard()
    got, snaps = _far_run(tmp_path, _far_image(), STRADDLE, ("--fidb", str(FIDB9)))
    assert _straddle_in(snaps["pre"]), snaps["pre"]
    assert [x[2:4] for x in _farcall_lines(got)] == [["farcall", "removed"]], got
    assert _far_counts(got) == ("1", "0", "1"), got
    # code units, bookmarks, references, labels, bodies, signatures, property maps
    assert snaps["run0"] == snaps["pre"], _same(snaps["pre"], snaps["run0"])


@pytest.mark.ghidra
@needs_r9
def test_farcall_straddle_junk_runs_on_not_kept_restores_everything(tmp_path):
    _prefs_guard()
    got, snaps = _far_run(tmp_path, _far_image(FAR_TARGET_RUNON), STRADDLE,
                          ("--fidb", str(FIDB9)))
    pre = snaps["pre"]
    assert any(x.startswith("CU 000ff 3 ") for x in pre), pre       # the straddler
    assert any(x.startswith("CU 00102 2 ") for x in pre), pre       # junk past it
    assert any(x.startswith("CU 00106 3 ") for x in pre), pre       # back in step
    assert any(x.startswith("BM 00100 Error Bad Instruction") and "conflicting" in x
               for x in pre), pre
    assert [x[2:4] for x in _farcall_lines(got)] == [["farcall", "removed"]], got
    assert _far_counts(got) == ("1", "0", "1"), got
    # code units, bookmarks, references, labels, bodies, signatures, property maps
    assert snaps["run0"] == pre, _same(pre, snaps["run0"])


@pytest.mark.ghidra
@needs_r9
@pytest.mark.parametrize("case", ["straddle", "plain"])
def test_farcall_undo_restores_body(tmp_path, case):
    """A kept split (the test hook keeps it without a match), then --undo: the program is
    back to the before-state, the split record and its property map gone."""
    _prefs_guard()
    image, setup, target = (_far_image(), STRADDLE, "00100") if case == "straddle" \
        else (PLAIN_IMAGE, PLAIN, "00010")
    got, snaps = _far_run(tmp_path, image, setup,
                          ("--fidb", str(FIDB9), "--keep-unmatched", "all"), ("--undo",))
    assert [x[2:5] for x in _farcall_lines(got)] == \
        [["farcall", "kept", "kept unmatched (test hook)"]], got
    mid = snaps["run0"]
    split = _fn(mid, target)
    assert len(split) == 1 and "TP_STORED_TARGET" in split[0], mid
    assert "PM TP stored target split" in mid, mid
    assert _fn(mid, "00000") != _fn(snaps["pre"], "00000"), mid
    if case == "straddle":
        assert not _straddle_in(mid), mid
    assert "CREATETPSTOREDTARGETS OK mode=undo removed=1 farcall_restored=1" in got, got
    assert snaps["run1"] == snaps["pre"], _same(snaps["pre"], snaps["run1"])


@pytest.mark.ghidra
@needs_r9
def test_farcall_undo_restores_after_split_function_deleted_by_hand(tmp_path):
    _prefs_guard()
    got, snaps = _far_run(tmp_path, PLAIN_IMAGE, PLAIN,
                          ("--fidb", str(FIDB9), "--keep-unmatched", "all"),
                          ("RmFn.java", "10"), ("--undo",))
    assert _fn(snaps["run0"], "00010") and not _fn(snaps["run1"], "00010"), snaps["run1"]
    assert "CREATETPSTOREDTARGETS OK mode=undo removed=0 farcall_restored=1" in got, got
    assert snaps["run2"] == snaps["pre"], _same(snaps["pre"], snaps["run2"])


@pytest.mark.ghidra
@needs_r9
@pytest.mark.parametrize("case,hook", [("straddle", "--fail-after-create"),
                                       ("straddle", "--cancel-after-create"),
                                       ("plain", "--fail-after-create")])
def test_farcall_failure_after_split_restores_body(tmp_path, case, hook):
    _prefs_guard()
    image, setup = (_far_image(), STRADDLE) if case == "straddle" else (PLAIN_IMAGE, PLAIN)
    got, snaps = _far_run(tmp_path, image, setup, ("--fidb", str(FIDB9), hook))
    assert any(x.startswith("CREATETPSTOREDTARGETS FAILED: ") for x in got), got
    assert not any(x.startswith("CREATETPSTOREDTARGETS OK") for x in got), got
    assert snaps["run0"] == snaps["pre"], _same(snaps["pre"], snaps["run0"])


@pytest.mark.ghidra
@needs_r9
def test_farcall_two_in_one_container_not_kept(tmp_path):
    """Two targets in one function: one split per round, each restored before the next."""
    _prefs_guard()
    got, snaps = _far_run(tmp_path, TWO_IMAGE, TWO, ("--fidb", str(FIDB9)))
    assert _fn(snaps["pre"], "00000") == ["FN 00000 T.Main 00000-00010,00014-00016 []"], \
        snaps["pre"]
    assert sorted(x[1] + " " + x[3] for x in _farcall_lines(got)) == \
        ["0000:000e removed", "0000:0014 removed"], got
    assert _far_counts(got) == ("2", "0", "2") and _sentinel(got)["rounds"] == "2", got
    assert _sentinel(got)["farcall_deferred"] == "0", got
    assert snaps["run0"] == snaps["pre"], _same(snaps["pre"], snaps["run0"])


# F: five targets in one function (0023, 0026, 0029, 002c, 002f; each a 3-byte routine
# ending in a return, reached by a chain of conditional jumps and a last unconditional one):
# one split per round and 4 rounds leave the fifth deferred.
FIVE_IMAGE = bytes.fromhex("".join(f"9a{t:02x}000000" for t in (0x23, 0x26, 0x29, 0x2c, 0x2f))
                           + "7408" "7409" "740a" "740b" "eb0c"
                           + "404bc3" * 5).ljust(0x200, b"\0")
FIVE = ("reloc=3", "reloc=8", "reloc=d", "reloc=12", "reloc=17", "fn=0:T.Main")


@pytest.mark.ghidra
@needs_r9
def test_farcall_fifth_target_in_one_container_is_deferred(tmp_path):
    _prefs_guard()
    got, snaps = _far_run(tmp_path, FIVE_IMAGE, FIVE, ("--fidb", str(FIDB9)))
    res = sorted((x[1], x[3]) for x in _farcall_lines(got))
    assert res == [("0000:0023", "removed"), ("0000:0026", "removed"),
                   ("0000:0029", "removed"), ("0000:002c", "removed"),
                   ("0000:002f", "deferred")], got
    s = _sentinel(got)
    assert _far_counts(got) == ("4", "0", "4") and s["farcall_deferred"] == "1", s
    assert s["rounds"] == "4", s
    assert snaps["run0"] == snaps["pre"], _same(snaps["pre"], snaps["run0"])


@pytest.mark.ghidra
@needs_r9
@pytest.mark.parametrize("keep", ["0000:000e", "0000:0014"])
def test_farcall_two_in_one_container_one_kept(tmp_path, keep):
    """One kept, the other removed (restored to the body the kept one left); then --undo."""
    _prefs_guard()
    got, snaps = _far_run(tmp_path, TWO_IMAGE, TWO,
                          ("--fidb", str(FIDB9), "--keep-unmatched", keep), ("--undo",))
    res = {x[1]: x[3] for x in _farcall_lines(got)}
    assert res == {"0000:000e": "kept" if keep.endswith("e") else "removed",
                   "0000:0014": "kept" if keep.endswith("4") else "removed"}, got
    kept_at = "0000e" if keep.endswith("e") else "00014"
    other = "00014" if keep.endswith("e") else "0000e"
    mid = snaps["run0"]
    assert _fn(mid, kept_at) and not _fn(mid, other), mid
    body = "00000-0000d,00014-00016" if keep.endswith("e") else "00000-00010"
    assert _fn(mid, "00000") == [f"FN 00000 T.Main {body} []"], mid
    assert "CREATETPSTOREDTARGETS OK mode=undo removed=1 farcall_restored=1" in got, got
    assert snaps["run1"] == snaps["pre"], _same(snaps["pre"], snaps["run1"])


@pytest.mark.ghidra
@needs_r9
def test_farcall_two_in_one_container_both_kept_then_undo(tmp_path):
    _prefs_guard()
    got, snaps = _far_run(tmp_path, TWO_IMAGE, TWO,
                          ("--fidb", str(FIDB9), "--keep-unmatched", "all"), ("--undo",))
    assert _far_counts(got) == ("2", "2", "0"), got
    mid = snaps["run0"]
    assert _fn(mid, "0000e") and _fn(mid, "00014"), mid
    assert _fn(mid, "00000") == ["FN 00000 T.Main 00000-0000d []"], mid
    assert "CREATETPSTOREDTARGETS OK mode=undo removed=2 farcall_restored=2" in got, got
    assert snaps["run1"] == snaps["pre"], _same(snaps["pre"], snaps["run1"])


@pytest.mark.ghidra
@needs_r9
def test_farcall_split_overlapping_another_function_is_not_made(tmp_path):
    _prefs_guard()
    got, snaps = _far_run(tmp_path, OVL_IMAGE, OVL, ("--fidb", str(FIDB9)))
    assert _fn(snaps["pre"], "00000") == ["FN 00000 T.Main 00000-00011 []"], snaps["pre"]
    assert _fn(snaps["pre"], "0003c") == ["FN 0003c T.H 0003c-00040 []"], snaps["pre"]
    assert [x[1:5] for x in _farcall_lines(got)] == [
        ["0000:0010", "farcall", "removed", "split body would overlap another function"]], got
    assert _far_counts(got) == ("1", "0", "1"), got
    assert snaps["run0"] == snaps["pre"], _same(snaps["pre"], snaps["run0"])


@pytest.mark.ghidra
def test_farcall_keep_unmatched_hook_is_gated(tmp_path):
    _prefs_guard()
    got, snaps = _far_run(tmp_path / "a", PLAIN_IMAGE, PLAIN,
                          ("--dry-run", "--keep-unmatched", "all"), hooks=False)
    assert any(x.startswith("CREATETPSTOREDTARGETS USAGE: --keep-unmatched is a test hook")
               for x in got), got
    got, snaps = _far_run(tmp_path / "b", PLAIN_IMAGE, PLAIN,
                          ("--undo", "--keep-unmatched", "all"))
    assert "CREATETPSTOREDTARGETS USAGE: --undo takes no other argument" in got, got
    assert snaps["run0"] == snaps["pre"], _same(snaps["pre"], snaps["run0"])


@pytest.mark.ghidra
def test_farcall_target_at_entry_is_not_candidate(tmp_path):
    _prefs_guard()
    got, snaps = _far_run(tmp_path, PLAIN_IMAGE, PLAIN + ("fn=10:T.Callee",), ("--dry-run",))
    assert _fn(snaps["pre"], "00010"), snaps["pre"]
    assert not _farcall_lines(got), got
    assert _sentinel(got)["farcall_candidates"] == "0", got
    assert snaps["run0"] == snaps["pre"], _same(snaps["pre"], snaps["run0"])


@pytest.mark.ghidra
def test_farcall_same_block_inside_instruction_is_not_candidate(tmp_path):
    _prefs_guard()
    got, snaps = _far_run(tmp_path, _far_image(), SAME_BLOCK, ("--dry-run",))
    assert _straddle_in(snaps["pre"]), snaps["pre"]   # same junk, but no block boundary
    assert not _farcall_lines(got), got
    assert _sentinel(got)["farcall_candidates"] == "0", got
    assert snaps["run0"] == snaps["pre"], _same(snaps["pre"], snaps["run0"])


def _system_start(map_path: Path) -> int:
    """InitTurbo's truth address, linear: the start of the System segment (InitTurbo is its
    first routine), for an MZ image loaded at segment 1000."""
    for ln in map_path.read_text(errors="replace").splitlines():
        f = ln.split()
        if len(f) >= 5 and f[3].upper() == "SYSTEM" and f[4] == "CODE":
            return 0x10000 + int(f[0].rstrip("Hh"), 16)
    raise AssertionError(f"no System segment in {map_path}")


def _near(snap: list[str], lo: int, hi: int) -> list[str]:
    """CU, BM and REF lines whose (first) address is in [lo, hi], linear."""
    out = []
    for x in snap:
        f = x.split()
        if f[0] in ("CU", "BM", "REF") and len(f[1]) == 5 and lo <= int(f[1], 16) <= hi:
            out.append(x)
    return out


@pytest.mark.ghidra
@pytest.mark.parametrize("slug", ["55", "70"])
def test_farcall_probe_splits_initturbo(tmp_path, slug):
    """A MISS probe (PROBE87, odd padding before System) imported fresh: the split gives
    InitTurbo its own function, which FID names; entry no longer holds it. A second run has
    no farcall candidate and changes nothing; --undo puts entry's body, the junk instruction
    and its conflict bookmark back."""
    probe = ROOT / "local" / "build" / slug / "PROBE87" / "PROBE87.EXE"
    if not (FIDB9.exists() and probe.exists()):
        pytest.skip("Borland input absent")
    t = _system_start(probe.with_suffix(".MAP"))
    truth, seg_truth = f"{t:05x}", f"{t // 16:04x}:0000"
    names = probe.parent / "NAMES.csv"
    if names.exists() and ",InitTurbo,System," in names.read_text():
        assert f"{seg_truth},InitTurbo,System," in names.read_text(), seg_truth
    _prefs_guard()
    (tmp_path / "Snap.java").write_text(SNAP_JAVA)
    (tmp_path / "pm").mkdir()
    fidb = ("--fidb", str(FIDB9))
    r = subprocess.run(
        [str(ROOT / "scripts/ghidra-headless"), str(tmp_path / "pm"), "p",
         "-import", str(probe), "-processor", "x86:LE:16:Real Mode", "-deleteProject",
         "-scriptPath", f"{ROOT / 'ghidra_scripts'};{tmp_path}",
         "-preScript", "MzLastPage.java", str(probe), str(tmp_path / "mz.csv"),
         "-postScript", "Snap.java", "pre",
         "-postScript", "CreateTpStoredTargets.java", *fidb, "-postScript", "Snap.java", "run0",
         "-postScript", "CreateTpStoredTargets.java", *fidb, "-postScript", "Snap.java", "run1",
         "-postScript", "CreateTpStoredTargets.java", "--undo",
         "-postScript", "Snap.java", "run2"],
        capture_output=True, text=True, timeout=1800)
    _prefs_guard()
    out = r.stdout + r.stderr
    got = _lines(out)
    snaps = _snaps(out)
    for label in ("pre", "run0", "run1", "run2"):
        assert snaps.get(label, [])[-1:] == ["END"], (label, out[-3000:])

    def entry(snap):
        e = [x for x in snap if x.startswith("FN ") and x.split()[2] == "entry"]
        assert len(e) == 1, snap
        return e[0]

    # before: the MISS state: no function at InitTurbo, a conflict error on it, and the
    # junk instruction (the one covering InitTurbo's first byte) has no references
    pre = snaps["pre"]
    assert not _fn(pre, truth), _near(pre, t - 16, t + 16)
    assert any(x.startswith(f"BM {truth} Error Bad Instruction") and "conflicting" in x
               for x in pre), _near(pre, t - 16, t + 16)
    junk = [x for x in _near(pre, t - 15, t) if x.startswith("CU ") and
            int(x.split()[1], 16) + int(x.split()[2]) > t]
    assert len(junk) == 1 and int(junk[0].split()[1], 16) < t, _near(pre, t - 16, t + 16)
    j0 = int(junk[0].split()[1], 16)
    assert not [x for x in _near(pre, j0, j0) if x.startswith("REF ")], junk
    # run 0: InitTurbo split out, kept, FID-named
    assert ["TPSTORED", seg_truth, "farcall", "kept", "System.InitTurbo"] in \
        [x.split("\t") for x in got], got
    fn = _fn(snaps["run0"], truth)
    assert len(fn) == 1 and "TP_STORED_TARGET" in fn[0], fn
    assert f"BM {truth} Analysis TP stored target farcall target; Function ID: " \
        "System.InitTurbo" in snaps["run0"], _near(snaps["run0"], t - 16, t + 16)
    body0 = entry(snaps["run0"])
    assert body0 != entry(pre)
    for rng in body0.split()[3].split(","):
        lo, hi = (int(a, 16) for a in rng.split("-"))
        assert not lo <= t <= hi, body0
    assert _far_counts(got, 0) == ("1", "1", "0"), got
    # run 1: no farcall candidate, nothing changed
    s1 = _sentinel(got, 1)
    assert (s1["farcall_candidates"], s1["kept"]) == ("0", "0"), s1
    assert snaps["run1"] == snaps["run0"], (
        _same(snaps["run0"], snaps["run1"]),
        [x for x in got if x.startswith(("TPSTORED\t", "CREATETPSTOREDTARGETS"))])
    # --undo: entry's body, the junk instruction and its bookmark are back
    assert _sentinel(got, 2)["farcall_restored"] == "1", got
    assert entry(snaps["run2"]) == entry(pre)
    assert _near(snaps["run2"], t - 16, t + 16) == _near(pre, t - 16, t + 16)
    assert [x for x in snaps["run2"] if x.startswith("SIG ") and " entry" in x] == \
        [x for x in pre if x.startswith("SIG ") and " entry" in x]
    assert not any(x.startswith("PM ") for x in snaps["run2"]), snaps["run2"][-5:]
