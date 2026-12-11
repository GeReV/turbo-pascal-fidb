"""ApplyTpPrototypes.java's derived pass: the sidecar's `relations` name the routines a FID-named
installer hands to DOS (set vector) or stores as a far pointer. Ghidra-marked; a synthetic raw
image, the same harness as tests/test_stored_targets.py, no FidDb needed."""
import csv
import json
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
APPLY = ROOT / "ghidra_scripts" / "ApplyTpPrototypes.java"
STORED = ROOT / "ghidra_scripts" / "CreateTpStoredTargets.java"
SHA = "0" * 64
SIDECAR_NAME = "turbo-pascal-7.0-real-mode.prototypes.json"

# The installer at 0000 (named System.InitTurbo, source ANALYSIS, as FID names it):
#   0000 PUSH CS; POP DS; MOV DX,0140h; MOV AX,2524h; INT 21h   -> vector 24h: 0140
#   000a MOV word [0100],0160h; MOV word [0102],CS                -> store 1/1:   0160
#   0014 RET
INSTALLER = bytes.fromhex("0e1f" "ba4001" "b82425" "cd21" "c70600016001" "8c0e0201" "c3")
SETVEC = {"installer": "System.InitTurbo", "kind": "setvec", "vector": 0x24, "ordinal": None,
          "count": None, "target": "System.Int24Handler", "where": "MAIN.ASM:160",
          "mechanism": "an interrupt 24h handler"}
STORE = {"installer": "System.InitTurbo", "kind": "store", "vector": None, "ordinal": 1,
         "count": 1, "target": "System.HeapFailure", "where": "MAIN.ASM:70",
         "mechanism": "the HeapError default"}
ROW = {"name": "System.Int24Handler", "kind": "pascal_far", "distance": "far",
       "convention": "__stdcall16far", "fallback": None, "purge": 0, "params": [],
       "returns": None, "flags_out": [], "clobbers": [], "source": "MAIN.ASM:160",
       "source_kind": "hand", "row_sha": SHA}

PROBEFNS_JAVA = """\
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import java.util.*;

public class ProbeFns extends GhidraScript {
	@Override
	public void run() throws Exception {
		BookmarkManager bm = currentProgram.getBookmarkManager();
		for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
			List<String> tags = new ArrayList<>();
			for (FunctionTag t : f.getTags()) {
				tags.add(t.getName());
			}
			Collections.sort(tags);
			Bookmark b = bm.getBookmark(f.getEntryPoint(), BookmarkType.ANALYSIS,
				"TP derived name");
			println("PROBEFN\\t" + f.getEntryPoint() + "\\t" + f.getName(true) + "\\t" +
				f.getSymbol().getSource() + "\\t" + String.join(";", tags) + "\\t" +
				(b == null ? "-" : b.getComment()) + "\\t" + f.getSignatureSource() + "\\t" +
				f.getCallingConventionName());
		}
		println("PROBEFN COUNT " + currentProgram.getFunctionManager().getFunctionCount());
	}
}
"""

# MkFn args: OFFSET=NAME=SOURCE[=fid] makes a function (SOURCE DEFAULT: left FUN_...; `fid`:
# the bookmark Function ID leaves on a name it applied); `noexec` clears the block's
# execute flag.
MKFN_JAVA = """\
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;

public class MkFn extends GhidraScript {
	@Override
	public void run() throws Exception {
		for (String a : getScriptArgs()) {
			if (a.equals("noexec")) {
				currentProgram.getMemory().getBlocks()[0].setExecute(false);
				continue;
			}
			String[] p = a.split("=");
			Address at = currentProgram.getMinAddress().add(Integer.parseInt(p[0], 16));
			disassemble(at);
			Function f = createFunction(at, null);
			if (!p[2].equals("DEFAULT")) {
				f.setName(p[1], SourceType.valueOf(p[2]));
			}
			if (p.length > 3 && p[3].equals("fid")) {
				currentProgram.getBookmarkManager().setBookmark(at, BookmarkType.ANALYSIS,
					"Function ID Analyzer", "Single Match, test");
			}
		}
	}
}
"""


def _prefs_guard():
    r = subprocess.run(["scripts/ghidra-headless", "--check-prefs"],
                       cwd=ROOT, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, "prefs guard: a user FidDb is registered:\n" + r.stdout


def _image(installer=INSTALLER, extra=()) -> bytes:
    img = bytearray(b"\x90" * 0x200)
    img[0:len(installer)] = installer
    for off in (0x140, 0x160):
        img[off:off + 4] = bytes.fromhex("40404bc3")   # INC AX x2; DEC BX; RET
    for off, b in extra:
        img[off:off + len(b)] = b
    return bytes(img)


def _sidecar(d: Path, relations=None, functions=()) -> Path:
    sc = {"format": "tp-fidb prototypes sidecar 1", "slug": "70", "library": "7.0 (1992)",
          "category": "/TP-RTL/7.0 (1992)",
          "fidbs": [{"file": "turbo-pascal-real-mode.fidb", "sha256": SHA},
                    {"file": "turbo-pascal-7-real-mode.fidb", "sha256": SHA}],
          "table_sha256": SHA, "pstrings": [], "structures": [], "conventions": [],
          "functions": list(functions)}
    if relations is not None:
        sc["relations"] = relations
    p = d / SIDECAR_NAME
    p.write_text(json.dumps(sc))
    return p


def _run(tmp_path: Path, fns, relations=None, functions=(), image=None):
    """Import the image, make the functions `fns` (offset=name=SOURCE), apply the sidecar,
    list the functions. Returns (sentinel lines, PROBEFN rows by name, count, ledger rows)."""
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "raw.bin").write_bytes(image or _image())
    (tmp_path / "ProbeFns.java").write_text(PROBEFNS_JAVA)
    (tmp_path / "MkFn.java").write_text(MKFN_JAVA)
    (tmp_path / "pm").mkdir()
    sc = _sidecar(tmp_path, relations, functions)
    ledger = tmp_path / "ledger.csv"
    r = subprocess.run(
        [str(ROOT / "scripts/ghidra-headless"), str(tmp_path / "pm"), "p",
         "-import", str(tmp_path / "raw.bin"), "-loader", "BinaryLoader",
         "-processor", "x86:LE:16:Real Mode", "-noanalysis", "-deleteProject",
         "-scriptPath", f"{ROOT / 'ghidra_scripts'};{tmp_path}",
         "-postScript", "MkFn.java", *fns,
         "-postScript", "ProbeFns.java",
         "-postScript", "ApplyTpPrototypes.java", str(sc), str(ledger),
         "-postScript", "ProbeFns.java"],
        capture_output=True, text=True, timeout=600)
    _prefs_guard()
    text = r.stdout + r.stderr
    sent, rows, counts = [], {}, []
    for ln in text.splitlines():
        i = ln.find("APPLYTPPROTOTYPES ")
        if i >= 0:
            s = ln[i:].rstrip().removesuffix(" (GhidraScript)").rstrip()
            if s not in sent:
                sent.append(s)
        i = ln.find("PROBEFN")
        if i >= 0:
            s = ln[i:].rstrip().removesuffix(" (GhidraScript)").rstrip()
            if s.startswith("PROBEFN COUNT "):
                counts.append(int(s.split()[-1]))
            else:
                p = s.split("\t")
                rows[p[2]] = p
    led = list(csv.DictReader(open(ledger, newline=""))) if ledger.exists() else []
    assert len(counts) == 2, text[-4000:]
    return sent, rows, counts, led, text


def _derived(led):
    return [(x["action"], x["name"], x["detail"]) for x in led
            if x["action"].startswith("derived")]


INIT = "0000=System.InitTurbo=ANALYSIS=fid"


@pytest.mark.ghidra
def test_derived_names_setvec_and_store_targets(tmp_path):
    _prefs_guard()
    sent, rows, counts, led, text = _run(tmp_path, [INIT], [SETVEC, STORE])
    assert sent == ["APPLYTPPROTOTYPES OK applied=0 skipped=0 conventions=0/0 relations=2 "
                    "derived=2 derived_skipped=0"], text[-4000:]
    assert counts == [1, 3]
    h = rows["System.Int24Handler"]
    assert h[1] == "0000:0140" and h[3] == "AI" and h[4] == "TP_DERIVED", h
    assert h[5] == ("derived: System.InitTurbo setvec 24h -> System.Int24Handler; "
                    "an interrupt 24h handler; source MAIN.ASM:160"), h
    f = rows["System.HeapFailure"]
    assert f[1] == "0000:0160" and f[4] == "TP_DERIVED", f
    assert f[5] == ("derived: System.InitTurbo store 1/1 -> System.HeapFailure; "
                    "the HeapError default; source MAIN.ASM:70"), f
    assert [(a, n) for a, n, _ in _derived(led)] == [("derived", "System.Int24Handler"),
                                                     ("derived", "System.HeapFailure")]
    assert [x["address"] for x in led if x["action"] == "derived"] == ["0000:0140",
                                                                       "0000:0160"]


@pytest.mark.ghidra
def test_derived_skips_duplicate_installer(tmp_path):
    _prefs_guard()
    sent, rows, counts, led, text = _run(
        tmp_path, [INIT, "0080=System.InitTurbo=ANALYSIS=fid"], [SETVEC])
    assert sent == ["APPLYTPPROTOTYPES OK applied=0 skipped=0 conventions=0/0 relations=1 "
                    "derived=0 derived_skipped=1"], text[-4000:]
    assert counts == [2, 2]
    assert _derived(led) == [("derived-skipped", "System.Int24Handler",
                              "installer not unique: System.InitTurbo on 0000:0000;0000:0080")]


@pytest.mark.ghidra
def test_derived_keeps_user_name(tmp_path):
    _prefs_guard()
    sent, rows, counts, led, text = _run(tmp_path, [INIT, "0140=MyHandler=USER_DEFINED"],
                                         [SETVEC])
    assert "derived=0 derived_skipped=1" in sent[0], text[-4000:]
    assert counts == [2, 2]
    assert rows["MyHandler"][3] == "USER_DEFINED" and rows["MyHandler"][4] == "", rows
    assert _derived(led) == [("derived-skipped", "System.Int24Handler",
                              "target has name MyHandler")]


@pytest.mark.ghidra
def test_derived_skips_target_inside_function(tmp_path):
    _prefs_guard()
    # 013c: four NOPs falling into the 0140 bytes: one function whose body holds 0140
    sent, rows, counts, led, text = _run(tmp_path, [INIT, "013c=T.Wrap=USER_DEFINED"],
                                         [SETVEC])
    assert "derived=0 derived_skipped=1" in sent[0], text[-4000:]
    assert counts == [2, 2]
    assert _derived(led) == [("derived-skipped", "System.Int24Handler",
                              "inside the body of T.Wrap")]


@pytest.mark.ghidra
def test_derived_count_mismatch_skips(tmp_path):
    _prefs_guard()
    two = dict(STORE, count=2)
    sent, rows, counts, led, text = _run(tmp_path, [INIT], [two])
    assert "relations=1 derived=0 derived_skipped=1" in sent[0], text[-4000:]
    assert counts == [1, 1]
    assert _derived(led) == [("derived-skipped", "System.HeapFailure", "store count 1!=2")]


@pytest.mark.ghidra
def test_derived_target_gets_prototype(tmp_path):
    _prefs_guard()
    sent, rows, counts, led, text = _run(tmp_path, [INIT], [SETVEC], [ROW])
    assert sent == ["APPLYTPPROTOTYPES OK applied=1 skipped=0 conventions=0/0 relations=1 "
                    "derived=1 derived_skipped=0"], text[-4000:]
    h = rows["System.Int24Handler"]
    assert (h[6], h[7]) == ("AI", "__stdcall16far"), h
    assert [x["action"] for x in led if x["name"] == "System.Int24Handler"] == ["derived",
                                                                                "applied"]


@pytest.mark.ghidra
def test_sidecar_without_relations_applies_as_before(tmp_path):
    _prefs_guard()
    sent, rows, counts, led, text = _run(
        tmp_path, [INIT, "0140=System.Int24Handler=ANALYSIS=fid"], None, [ROW])
    assert sent == ["APPLYTPPROTOTYPES OK applied=1 skipped=0 conventions=0/0 relations=0 "
                    "derived=0 derived_skipped=0"], text[-4000:]
    assert counts == [2, 2]
    assert _derived(led) == []


@pytest.mark.ghidra
def test_derived_setvec_halves_never_pair_across_a_join(tmp_path):
    """The port of tests/test_tpnames.py's stale-AL case: one path sets AL = 24h only, the
    other AX = 2524h then AL = 00h; both reach MOV AH,25h; MOV DX,0140h; INT 21h. The vector
    is not one value, so the relation finds no site and names nothing."""
    _prefs_guard()
    code = bytes([0x0E, 0x1F, 0x84, 0xC9, 0x74, 0x04, 0xB0, 0x24, 0xEB, 0x06,
                  0xB0, 0x24, 0xB4, 0x25, 0xB0, 0x00,
                  0xB4, 0x25, 0xBA, 0x40, 0x01, 0xCD, 0x21, 0xC3])
    sent, rows, counts, led, text = _run(tmp_path, [INIT], [SETVEC], image=_image(code))
    assert "relations=1 derived=0 derived_skipped=1" in sent[0], text[-4000:]
    assert counts == [1, 1]
    assert _derived(led) == [("derived-skipped", "System.Int24Handler",
                              "vector 24h set 0 times in the body of System.InitTurbo")]


def test_apply_and_stored_share_one_flow_class():
    """The two scripts carry the same byte data-flow class (each script stays one file, so a
    vendored copy keeps working): the TpFlow bodies are identical."""
    def body(p):
        t = p.read_text()
        m = re.search(r"// --- TpFlow BEGIN.*?// --- TpFlow END", t, re.S)
        assert m, p
        return m[0]
    assert body(APPLY) == body(STORED)


def test_apply_header_documents_the_derived_pass():
    header = APPLY.read_text().split("//@category")[0]
    for s in ("relations=", "derived=", "derived_skipped=", "TP_DERIVED", "TP derived name",
              "derived-skipped", "Ghidra function body"):
        assert s in header, s


@pytest.mark.ghidra
@pytest.mark.parametrize("installer", ["0000=System.InitTurbo=USER_DEFINED",
                                       "0000=System.InitTurbo=ANALYSIS"],
                         ids=["user-defined", "analysis-without-fid-bookmark"])
def test_derived_skips_installer_not_fid_named(tmp_path, installer):
    _prefs_guard()
    sent, rows, counts, led, text = _run(tmp_path, [installer], [SETVEC])
    assert "relations=1 derived=0 derived_skipped=1" in sent[0], text[-4000:]
    assert counts == [1, 1]
    (got,) = _derived(led)
    assert got[0] == "derived-skipped" and got[2].startswith(
        "installer not FID-named: System.InitTurbo at 0000:0000"), got


@pytest.mark.ghidra
def test_derived_target_outside_block(tmp_path):
    """The installer's block is not executable: the target is in it, but not in an
    initialized, executable block."""
    _prefs_guard()
    sent, rows, counts, led, text = _run(tmp_path, [INIT, "noexec"], [SETVEC])
    assert "relations=1 derived=0 derived_skipped=1" in sent[0], text[-4000:]
    assert _derived(led) == [("derived-skipped", "System.Int24Handler",
                              "target outside block")]


@pytest.mark.ghidra
def test_derived_names_an_existing_default_function(tmp_path):
    """An unnamed function (FUN_) at the target is named; none is created (count 2 -> 2)."""
    _prefs_guard()
    sent, rows, counts, led, text = _run(tmp_path, [INIT, "0140=-=DEFAULT"], [SETVEC])
    assert sent == ["APPLYTPPROTOTYPES OK applied=0 skipped=0 conventions=0/0 relations=1 "
                    "derived=1 derived_skipped=0"], text[-4000:]
    assert counts == [2, 2]
    h = rows["System.Int24Handler"]
    assert h[1] == "0000:0140" and h[3] == "AI" and h[4] == "TP_DERIVED", h


@pytest.mark.ghidra
def test_derived_store_ordinal_two(tmp_path):
    """Two stored targets in the body (0160 first, then 0170): store 2/2 is 0170."""
    _prefs_guard()
    code = INSTALLER[:-1] + bytes.fromhex("c70604017001" "8c0e0601" "c3")
    two = dict(STORE, ordinal=2, count=2)
    sent, rows, counts, led, text = _run(tmp_path, [INIT], [two],
                                         image=_image(code, [(0x170, bytes.fromhex("40404bc3"))]))
    assert "relations=1 derived=1 derived_skipped=0" in sent[0], text[-4000:]
    assert rows["System.HeapFailure"][1] == "0000:0170", rows
    assert "store 2/2" in rows["System.HeapFailure"][5]


@pytest.mark.ghidra
def test_derived_creation_rolls_back_when_a_later_row_fails(tmp_path):
    _prefs_guard()
    bad = dict(ROW, params=[{"name": "x", "type": "uint16", "size": 2,
                             "storage": {"registers": ["QQ"]}}])
    sent, rows, counts, led, text = _run(tmp_path, [INIT], [SETVEC], [bad])
    assert len(sent) == 1 and sent[0].startswith("APPLYTPPROTOTYPES FAILED:") and \
        "no register QQ" in sent[0], text[-4000:]
    assert counts == [1, 1] and "System.Int24Handler" not in rows, rows
    assert led == [] and not (tmp_path / "ledger.csv").exists()


@pytest.mark.ghidra
def test_malformed_relations_are_refused(tmp_path):
    _prefs_guard()
    broken = {k: v for k, v in SETVEC.items() if k != "target"}
    sent, rows, counts, led, text = _run(tmp_path, [INIT], [broken])
    assert len(sent) == 1 and sent[0].startswith("APPLYTPPROTOTYPES REFUSED:") and \
        "malformed relation" in sent[0], text[-4000:]
    assert counts == [1, 1] and led == []


# The reproduction of the gap fix (review of 5280f78): AX = 2524h is set, then a JMP over one
# undisassembled byte reaches PUSH CS; POP DS; MOV DX,0140h; INT 21h. tpnames decodes the
# gap byte, which reaches the label with nothing known, so AX is unknown there: no site.
GAP_SETVEC = bytes.fromhex("b82425" "eb01" "ff" "0e1f" "ba4001" "cd21" "c3")
# A store pair split by undisassembled bytes: JZ to the second store, the first store, two
# invalid bytes (FF FF), the second store. No pair spans the gap.
GAP_STORE = bytes.fromhex("7408" "c70600016001" "ffff" "8c0e0201" "c3")


@pytest.mark.ghidra
def test_derived_setvec_gap_forgets_registers(tmp_path):
    _prefs_guard()
    sent, rows, counts, led, text = _run(tmp_path, [INIT], [SETVEC], image=_image(GAP_SETVEC))
    assert "relations=1 derived=0 derived_skipped=1" in sent[0], text[-4000:]
    assert _derived(led) == [("derived-skipped", "System.Int24Handler",
                              "vector 24h set 0 times in the body of System.InitTurbo")]


@pytest.mark.ghidra
def test_derived_store_pair_never_spans_a_gap(tmp_path):
    _prefs_guard()
    sent, rows, counts, led, text = _run(tmp_path, [INIT], [STORE], image=_image(GAP_STORE))
    assert "relations=1 derived=0 derived_skipped=1" in sent[0], text[-4000:]
    assert _derived(led) == [("derived-skipped", "System.HeapFailure", "store count 0!=1")]
