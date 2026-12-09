"""carry: TP 6.0 System names from the 10-23-1990 release to 6-11-1991 (synthetic + real)."""
import struct
import subprocess
from pathlib import Path

import pytest

from tpfidb.carry import carry
from tpfidb.names import read_names
from tpfidb.tpu import Block, Entry, Reloc, SystemUnit
from test_tpu import _tpu

ROOT = Path(__file__).parent.parent
SCRIPT = ROOT / "scripts" / "tpcarry"
TPL90 = ROOT / "local" / "tp" / "60-1990" / "TURBO.TPL"
TPL91 = ROOT / "local" / "tp" / "60-1991" / "TURBO.TPL"
NAMES90 = ROOT / "reports" / "names-60-1990.csv"


def _unit(blocks, entries, fixups=None, relocs=None):
    """As tests/test_tiers.py: blocks are code bytes, entries (block, offset) from index 1.
    relocs: block -> [Reloc]; a block given here gets its fixups from those records."""
    fixups = dict(fixups or {})
    relocs = relocs or {}
    for i, rs in relocs.items():
        fixups[i] = {p for r in rs for p in (r.patch, r.patch + 1)}
    return SystemUnit("TPU9", [Block(i, len(c), c, sorted(fixups.get(i, [])),
                                     tuple(relocs.get(i, ())))
                               for i, c in enumerate(blocks)],
                      [Entry(k + 1, b, o) for k, (b, o) in enumerate(entries)])


A = bytes(range(0x10, 0x20))  # 16 bytes
B = bytes(range(0x30, 0x38))  # 8 bytes


def test_identical_entry_is_carried():
    u = _unit([A, B], [(0, 0), (1, 0)], {0: [2, 3]})
    assert carry(u, u, {2: "Foo"}) == ({2: "Foo"}, [])


def test_bytes_differ_only_at_fixups_is_carried():
    u1 = _unit([A], [(0, 0)], {0: [2, 3]})
    a2 = A[:2] + b"\xee\xff" + A[4:]
    u2 = _unit([a2], [(0, 0)], {0: [2, 3]})
    assert carry(u1, u2, {1: "Foo"}) == ({1: "Foo"}, [])


def test_bytes_differ_outside_fixups_is_not_carried():
    u1 = _unit([A], [(0, 0)], {0: [2, 3]})
    u2 = _unit([A[:5] + b"\x00" + A[6:]], [(0, 0)], {0: [2, 3]})
    assert carry(u1, u2, {1: "Foo"}) == ({}, [1])


def test_moved_fixup_is_not_carried():
    u1 = _unit([A], [(0, 0)], {0: [2, 3]})
    u2 = _unit([A], [(0, 0)], {0: [4, 5]})
    assert carry(u1, u2, {1: "Foo"}) == ({}, [1])


def test_longer_extent_is_not_carried():
    # same entry positions, but the 1991 block is longer: the extent to the block end grows.
    u1 = _unit([A], [(0, 0)])
    u2 = _unit([A + b"\x90\x90"], [(0, 0)])
    assert carry(u1, u2, {1: "Foo"}) == ({}, [1])


def test_too_few_compared_bytes_is_not_carried():
    code = bytes([0xE8, 0, 0, 0xCB, 0xC3])  # 5 bytes, 2 masked: 3 compared
    u = _unit([code], [(0, 0)], {0: [1, 2]})
    assert carry(u, u, {1: "Foo"}) == ({}, [1])
    u4 = _unit([code + b"\x90"], [(0, 0)], {0: [1, 2]})  # 4 compared: enough
    assert carry(u4, u4, {1: "Foo"}) == ({1: "Foo"}, [])


def test_unnamed_entry_is_not_carried_and_not_listed():
    u = _unit([A, B], [(0, 0), (1, 0)])
    assert carry(u, u, {1: "Foo"}) == ({1: "Foo"}, [])  # 2: in neither result


def test_layout_mismatch_raises():
    u = _unit([A, B], [(0, 0), (1, 0)])
    with pytest.raises(ValueError, match="index sets"):
        carry(u, _unit([A, B], [(0, 0), (1, 0), (1, 4)]), {1: "Foo"})
    with pytest.raises(ValueError, match="positions"):
        carry(u, _unit([A, B], [(0, 0), (1, 2)]), {1: "Foo"})
    with pytest.raises(ValueError, match="positions"):
        carry(u, _unit([A, B], [(0, 0), (0, 8)]), {1: "Foo"})


def test_block_sizes_may_differ():
    # block 0 grew, entry positions did not move: entry 2 (block 1) still carries.
    u1 = _unit([A, B], [(0, 0), (1, 0)])
    u2 = _unit([A + bytes(4), B], [(0, 0), (1, 0)])
    assert carry(u1, u2, {1: "X", 2: "Y"}) == ({2: "Y"}, [1])


def _reloc_pair(changed):
    """Entry 1 at 0..8 and entry 2 at 8..16 of block A; both units have the same bytes and the
    same fixup positions (2, 10). `changed` replaces entry 1's record in the second unit."""
    same = [Reloc(0xD0, 0, 0, 2), Reloc(0x10, 3, 4, 10)]
    u1 = _unit([A], [(0, 0), (0, 8)], relocs={0: same})
    u2 = _unit([A], [(0, 0), (0, 8)], relocs={0: [changed, same[1]]})
    assert u1.blocks[0].fixups == u2.blocks[0].fixups == [2, 3, 10, 11]
    return u1, u2


def test_identical_reloc_records_are_carried():
    u1, u2 = _reloc_pair(Reloc(0xD0, 0, 0, 2))
    assert carry(u1, u2, {1: "Foo", 2: "Bar"}) == ({1: "Foo", 2: "Bar"}, [])


def test_reloc_target_differs_is_not_carried():
    u1, u2 = _reloc_pair(Reloc(0xD0, 0, 1, 2))
    assert carry(u1, u2, {1: "Foo", 2: "Bar"}) == ({2: "Bar"}, [1])


def test_reloc_type_differs_is_not_carried():
    u1, u2 = _reloc_pair(Reloc(0x90, 0, 0, 2))
    assert carry(u1, u2, {1: "Foo", 2: "Bar"}) == ({2: "Bar"}, [1])


def test_reloc_ref_differs_is_not_carried():
    u1, u2 = _reloc_pair(Reloc(0xD0, 7, 0, 2))
    assert carry(u1, u2, {1: "Foo", 2: "Bar"}) == ({2: "Bar"}, [1])


def test_reloc_outside_extent_is_ignored():
    # the differing record (patch 2) lies in entry 1's extent, not entry 2's (8..16)
    u1, u2 = _reloc_pair(Reloc(0xA0, 9, 9, 2))
    assert carry(u1, u2, {2: "Bar"}) == ({2: "Bar"}, [])


def test_relocs_in_is_extent_relative_and_sorted():
    from tpfidb.carry import relocs_in
    u = _unit([A], [(0, 0)], relocs={0: [Reloc(0x10, 3, 4, 12), Reloc(0xD0, 1, 2, 9),
                                         Reloc(0x50, 0, 0, 2)]})
    assert relocs_in(u, (0, 8, 16)) == [(1, 0xD0, 1, 2), (4, 0x10, 3, 4)]


# --- CLI ------------------------------------------------------------------------------------

def _run(*args):
    return subprocess.run([str(SCRIPT), *map(str, args)], capture_output=True, text=True)


def _fixture(tmp_path, hand_body):
    """1990: blocks [A(16), B(8)], entries 1..4. 1991: block 0 grew by 0x10 (so every block-1
    full-link address moves); entry 2's extent runs to block 0's end, so it grew; 1, 3 and 4 are
    unchanged."""
    ents = [(0, 0), (0, 8), (1, 0), (1, 4)]
    t90 = _tpu(blocks=[(A, [2, 3]), (B, [])], entries=ents)
    t91 = _tpu(blocks=[(A + bytes(0x10), [2, 3]), (B, [])], entries=ents)
    p90, p91 = tmp_path / "90.TPL", tmp_path / "91.TPL"
    p90.write_bytes(t90)
    p91.write_bytes(t91)
    # 1990 full link: 1 -> 0000:0000, 2 -> 0000:0008, 3 -> 0000:0010, 4 -> 0000:0014
    names = tmp_path / "names90.csv"
    names.write_text("address,name,unit,source\n0000:0000,One,System,exact\n"
                     "0000:0008,Two,System,same-slot\n0000:0010,Three,System,hand\n")
    hand = tmp_path / "hand.csv"
    hand.write_text("index,name,evidence,reviewer\n" + hand_body)
    out, rep = tmp_path / "out.csv", tmp_path / "rep.md"
    return ["--tpl-from", p90, "--tpl-to", p91, "--names-from", names, "--hand", hand,
            "--out", out, "--report", rep], out, rep


def _report_table(rep):
    rows = {}
    for line in rep.read_text().splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) >= 6 and cells[0].isdigit():
            rows[int(cells[0])] = cells
    return rows


def test_cli_writes_full_link_rows_and_report(tmp_path):
    args, out, rep = _fixture(tmp_path, "2,Deux,e,controller+review\n4,Four,e,pending\n")
    r = _run(*args)
    assert r.returncode == 0, r.stderr
    lines = out.read_text().splitlines()
    assert lines[0] == "address,name,unit,source"
    # 1991 full link: block 1 starts at 0x20, so 2 -> 0000:0008, 3 -> 0000:0020
    assert lines[1:] == ["0000:0000,One,System,carried", "0000:0008,Deux,System,hand",
                         "0000:0020,Three,System,carried"]
    assert all(r.source in ("carried", "hand") for r in read_names(out))
    t = _report_table(rep)
    assert sorted(t) == [1, 2, 3, 4]
    assert t[1][3:5] == ["exact", "carried"]  # 1990 tier, outcome
    assert t[2][3:5] == ["same-slot", "hand"]
    assert t[3][3:5] == ["hand", "carried"]
    assert t[4][4] == "pending"
    assert "Four" not in out.read_text()
    assert r.stdout.strip().splitlines()[-1].startswith("TPCARRY ")
    assert "not-carried=2" in r.stdout


def test_cli_reports_differing_reloc_records(tmp_path):
    args, out, rep = _fixture(tmp_path, "")
    p91 = Path(args[args.index("--tpl-to") + 1])
    data = bytearray(p91.read_bytes())
    # the builder writes records for patches 2 and 3 (block 0, entry 1); change the first
    rec = struct.pack("<BBHHH", 0, 0xD0, 0, 0, 2)
    at = data.index(rec)
    struct.pack_into("<H", data, at + 4, 0x1234)  # its target word
    p91.write_bytes(bytes(data))
    r = _run(*args)
    assert r.returncode == 0, r.stderr
    assert "not-carried=1,2" in r.stdout
    assert "| 1 | One | exact | relocation records differ (2 of 4) | unnamed |" in \
        rep.read_text().splitlines()


def test_cli_hand_row_for_carried_index_is_an_error(tmp_path):
    args, out, _ = _fixture(tmp_path, "1,Dup,e,pending\n")
    r = _run(*args)
    assert r.returncode == 1 and "index 1" in r.stderr and not out.exists()


def test_cli_hand_row_for_unknown_index_is_an_error(tmp_path):
    args, _, _ = _fixture(tmp_path, "9,Typo,e,controller+review\n")
    r = _run(*args)
    assert r.returncode == 1 and "9" in r.stderr


def test_cli_names_row_off_any_entry_is_an_error(tmp_path):
    args, _, _ = _fixture(tmp_path, "")
    names = Path(args[args.index("--names-from") + 1])
    names.write_text("address,name,unit,source\n0000:0002,Odd,System,exact\n")
    r = _run(*args)
    assert r.returncode == 1 and "0000:0002" in r.stderr


def test_cli_names_from_row_must_have_a_named_tier(tmp_path):
    # `carried` is a valid names source, but not a 1990 naming tier (tiers.NAMED_TIERS).
    args, out, rep = _fixture(tmp_path, "")
    names = Path(args[args.index("--names-from") + 1])
    names.write_text("address,name,unit,source\n0000:0000,One,System,carried\n")
    r = _run(*args)
    assert r.returncode == 1 and "carried" in r.stderr and "Traceback" not in r.stderr
    assert not out.exists() and not rep.exists()


def test_cli_layout_mismatch_exits_1_and_writes_nothing(tmp_path):
    args, out, rep = _fixture(tmp_path, "")
    p91 = Path(args[args.index("--tpl-to") + 1])
    p91.write_bytes(_tpu(blocks=[(A, [2, 3]), (B, [])], entries=[(0, 0), (0, 8), (1, 0)]))
    r = _run(*args)
    assert r.returncode == 1 and "Traceback" not in r.stderr
    assert "entry index sets differ" in r.stderr and "only in from [4]" in r.stderr
    assert not out.exists() and not rep.exists()


def test_cli_unwritable_report_exits_1_and_writes_nothing(tmp_path):
    args, out, rep = _fixture(tmp_path, "")
    args[args.index("--report") + 1] = tmp_path / "no-such-dir" / "rep.md"
    r = _run(*args)
    assert r.returncode == 1 and "Traceback" not in r.stderr
    assert not out.exists()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["90.TPL", "91.TPL", "hand.csv",
                                                          "names90.csv"]


def test_cli_out_and_report_same_path_is_usage_error(tmp_path):
    args, out, _ = _fixture(tmp_path, "")
    args[args.index("--report") + 1] = tmp_path / "sub" / ".." / "out.csv"
    (tmp_path / "sub").mkdir()
    r = _run(*args)
    assert r.returncode == 2 and "same path" in r.stderr and "Traceback" not in r.stderr
    assert not out.exists()


@pytest.mark.parametrize("which", ["--out", "--report"])
def test_cli_output_that_is_a_directory_is_usage_error(tmp_path, which):
    args, out, rep = _fixture(tmp_path, "")
    d = tmp_path / "adir"
    d.mkdir()
    args[args.index(which) + 1] = d
    r = _run(*args)
    assert r.returncode == 2 and "directory" in r.stderr and "Traceback" not in r.stderr
    assert not out.exists() and not rep.exists() and list(d.iterdir()) == []


def test_cli_help_and_usage():
    r = _run("--help")
    assert r.returncode == 0 and "tpcarry" in r.stdout
    assert _run().returncode == 2


# --- the sources the output uses ------------------------------------------------------------

def test_names_sources_accept_carried(tmp_path):
    p = tmp_path / "n.csv"
    p.write_text("address,name,unit,source\n0000:0000,X,System,carried\n")
    assert read_names(p)[0].source == "carried"
    p.write_text("address,name,unit,source\n0000:0000,X,System,bogus\n")
    with pytest.raises(ValueError, match="source"):
        read_names(p)


# --- real: 10-23-1990 -> 6-11-1991 ----------------------------------------------------------

@pytest.mark.skipif(not (TPL90.exists() and TPL91.exists()), reason="Borland input absent")
def test_real_60_1991_carry():
    from tpfidb import tiers, tpu
    u90 = tpu.read_system_unit(TPL90.read_bytes())
    u91 = tpu.read_system_unit(TPL91.read_bytes())
    full = tiers.full_link_addresses(u90)
    by_addr = {r.address: r.name for r in read_names(NAMES90)}
    named = {k: by_addr[a] for k, a in full.items() if a in by_addr}
    carried, missed = carry(u90, u91, named)
    # 114 RCmp / 115 RFloat: identical 4-byte thunks, but only 2 unmasked bytes (< MIN_EXACT_
    # BYTES), so not carried; they go to hand review with the 4 that differ (ruling 2026-12-09).
    assert missed == [16, 52, 114, 115, 156, 160]
    assert len(carried) == 151  # 59 and 66 alias one address: 150 CSV rows
    assert len({tiers.full_link_addresses(u91)[k] for k in carried}) == 150


# --- freshness of the committed outputs ----------------------------------------------------

HAND91 = ROOT / "inputs" / "hand-names-60-1991.csv"
NAMES91 = ROOT / "reports" / "names-60-1991.csv"
REPORT91 = ROOT / "reports" / "carry-60-1991.md"


@pytest.mark.skipif(not (TPL90.exists() and TPL91.exists()), reason="Borland input absent")
def test_committed_60_1991_names_are_fresh(tmp_path, hand=None):
    """reports/names-60-1991.csv and reports/carry-60-1991.md are what tpcarry makes from the
    committed inputs today: an input edited without a rerun (a hand row flipped to `pending`,
    a 1990 name changed) fails here. `hand` overrides the hand file (the mutation check)."""
    # the report lists its inputs as given: run from the repo root with repo-relative paths,
    # as the committed report was made
    out, rep = tmp_path / "names.csv", tmp_path / "carry.md"
    rel = [str(x.relative_to(ROOT)) for x in (TPL90, TPL91, NAMES90, HAND91)]
    r = subprocess.run([str(SCRIPT), "--tpl-from", rel[0], "--tpl-to", rel[1],
                        "--names-from", rel[2], "--hand", str(hand) if hand else rel[3],
                        "--out", str(out), "--report", str(rep)],
                       capture_output=True, text=True, cwd=ROOT)
    assert r.returncode == 0, r.stdout + r.stderr
    assert out.read_bytes() == NAMES91.read_bytes(), "names-60-1991.csv is stale: rerun tpcarry"
    assert rep.read_bytes() == REPORT91.read_bytes(), "carry-60-1991.md is stale: rerun tpcarry"


@pytest.mark.skipif(not TPL90.exists(), reason="Borland input absent")
def test_60_1990_hand_names_are_reviewed():
    """Every `hand` row of reports/names-60-1990.csv is, by full-link address -> entry index
    (an address may hold aliased indices), a `controller+review` row of inputs/hand-names-60.csv
    with the same name."""
    from tpfidb import tiers, tpu
    full = tiers.full_link_addresses(tpu.read_system_unit(TPL90.read_bytes()))
    hand = tiers.read_hand_rows(ROOT / "inputs" / "hand-names-60.csv")
    rows = [r for r in read_names(NAMES90) if r.source == "hand"]
    assert rows
    for r in rows:
        ks = [k for k, a in full.items() if a == r.address]
        assert ks, f"{r.address} {r.name}: no entry at that full-link address"
        ok = [k for k in ks if k in hand and hand[k].reviewer == tiers.REVIEWED
              and hand[k].name == r.name]
        assert ok, f"{r.address} {r.name} (indices {ks}): no reviewed hand row with that name"
