import csv
import re
import struct
from pathlib import Path

import pytest

from tpfidb.tpu import (SIGNATURES, Block, Entry, Reloc, SystemUnit, TpuError, entry_record_size,
                        read_system_unit, unit_end)

ROOT = Path(__file__).parent.parent
TPL60 = ROOT / "local" / "tp" / "60-1990" / "TURBO.TPL"
TPL70 = ROOT / "local" / "tp" / "70" / "TURBO.TPL"
TPL50 = ROOT / "local" / "tp" / "50" / "TURBO.TPL"
TPL40 = ROOT / "local" / "tp" / "40" / "TURBO.TPL"
GRAPH40 = ROOT / "local" / "tp" / "40" / "GRAPH.TPU"
# 5.5: the installed copy, else the extracted 3.5" disk.
TPL55 = next((p for p in (ROOT / "local" / "tp" / "55" / "TURBO.TPL",
                          ROOT / "local" / "round2" / "x55a" / "files" /
                          "Borland Turbo Pascal 5.5 (3.5)_Disk1" / "TURBO.TPL") if p.exists()),
             ROOT / "local" / "tp" / "55" / "TURBO.TPL")
OVL = ROOT / "local" / "round1" / "ovl"
WORK60 = ROOT / "local" / "round1" / "work60"
WORK70 = ROOT / "local" / "round1" / "work70"

# Per-signature header words: (header end, code size, typed-const size, reloc size).
_LAYOUT = {"TPU0": (0x14, 0x16, 0x1A, 0x18), "TPU5": (0x18, 0x1A, 0x1E, 0x1C),
           "TPU6": (0x1A, 0x1C, 0x1E, 0x20),
           "TPU9": (0x1C, 0x1E, 0x20, 0x22), "TPUQ": (0x1E, 0x22, 0x24, 0x26)}


def _entry_rec(sig, blockword, offset):
    """TPU0/TPU5/TPU6 entry records are (block word, offset); later ones are (0, 0, block word,
    offset)."""
    if sig in ("TPU0", "TPU5", "TPU6"):
        return struct.pack("<2H", blockword, offset)
    return struct.pack("<4H", 0, 0, blockword, offset)


def _reloc_size(sig):
    return 6 if sig == "TPU0" else 8


def _reloc_rec(sig, rec):
    """rec = (type, ref, target, patch); TPU0 has no target word and a 0x40 first byte."""
    rtype, ref, target, patch = rec
    if sig == "TPU0":
        assert target == 0
        return struct.pack("<BBHH", 0x40, rtype, ref, patch)
    return struct.pack("<BBHHH", 0, rtype, ref, target, patch)


def _align(n):
    return (n + 15) & ~15


def _tpu(sig="TPU9", name=b"SYSTEM", blocks=(), entries=(), first=(0xFFFF, 0xFFFF),
         consts=b"", pad=b""):
    """Build a synthetic unit.

    blocks: (code bytes, [fixup patch offsets]); entries: (block index or None, offset),
    numbered from 1 (position 0 is the reserved record `first`).
    TPU5 differs as measured on the 5.0 TURBO.TPL: the name record has no type byte before the
    length, the block map precedes the entry table (+0x0C block map, +0x0E entry table, +0x10
    its end), block-map word 3 is 0, and the relocs precede the typed consts.
    TPU0 (4.0) is laid out like TPU5, two header words lower, with 6-byte fixup records
    (0x40, type, ref, patch): no target word.
    """
    he, cs, cz, rz = _LAYOUT[sig]
    v5 = sig in ("TPU5", "TPU0")
    hdr = bytearray(0x40)
    hdr[0:4] = sig.encode()
    name_ofs = len(hdr)
    if v5:
        name_rec = b"\x00\x00" + bytes([len(name)]) + name + b"Z\x00"
    else:
        name_rec = b"\x00\x00Y" + bytes([len(name)]) + name + b"\x00\x00"
    recs = [_entry_rec(sig, *first)]
    for blk, off in entries:
        recs.append(_entry_rec(sig, 0xFFFF if blk is None else blk * 8,
                               0xFFFF if blk is None else off))
    ent = b"".join(recs)
    bmap = b"".join(struct.pack("<4H", 0, len(code), _reloc_size(sig) * len(fx),
                                0 if v5 else 0xFFFF)
                    for code, fx in blocks)
    tables_ofs = name_ofs + len(name_rec)
    if v5:
        blk_ofs = tables_ofs
        ent_ofs = blk_ofs + len(bmap)
        tables = bmap + ent
        struct.pack_into("<HHHH", hdr, 0x08, name_ofs, 0, blk_ofs, ent_ofs)
    else:
        ent_ofs = tables_ofs
        blk_ofs = ent_ofs + len(ent)
        tables = ent + bmap
        struct.pack_into("<HHHH", hdr, 0x08, name_ofs, 0, ent_ofs, blk_ofs)
    tables_end = tables_ofs + len(tables)
    code = b"".join(c for c, _ in blocks)
    # a fixup is a patch offset (a type-0xD0 record) or a full (type, ref, target, patch)
    relocs = b"".join(_reloc_rec(sig, (0xD0, 0, 0, p) if isinstance(p, int) else p)
                      for _, fx in blocks for p in fx)
    struct.pack_into("<H", hdr, 0x10, tables_end)
    struct.pack_into("<H", hdr, he, tables_end)
    struct.pack_into("<H", hdr, cs, len(code))
    struct.pack_into("<H", hdr, cz, len(consts))
    struct.pack_into("<H", hdr, rz, len(relocs))
    head = bytes(hdr) + name_rec + tables
    out = head.ljust(_align(len(head)), b"\x00") + code
    for area in ((relocs, consts) if v5 else (consts, relocs)):
        out = out.ljust(_align(len(out)), b"\x00") + area
    return out.ljust(_align(len(out)), b"\x00") + pad


B0 = bytes(range(0x10, 0x10 + 12))
B1 = bytes(range(0x40, 0x40 + 7))


@pytest.mark.parametrize("sig", ["TPU0", "TPU5", "TPU6", "TPU9", "TPUQ"])
def test_synthetic_tpu(sig):
    data = _tpu(sig, blocks=[(B0, [1, 7]), (B1, [])],
                entries=[(0, 0), (None, 0), (1, 3)], consts=b"\x01\x02\x03")
    unit = read_system_unit(data)
    assert unit == SystemUnit(
        signature=sig,
        blocks=[Block(index=0, size=12, code=B0, fixups=[1, 2, 7, 8],
                      relocs=(Reloc(0xD0, 0, 0, 1), Reloc(0xD0, 0, 0, 7))),
                Block(index=1, size=7, code=B1, fixups=[])],
        entries=[Entry(index=1, block=0, offset=0), Entry(index=2, block=None, offset=0xFFFF),
                 Entry(index=3, block=1, offset=3)],
    )


def test_synthetic_tpu_keeps_reloc_records():
    # the builder writes one (0, 0xD0, 0, 0, patch) record per fixup, blocks in order
    data = _tpu(blocks=[(B0, [7, 1]), (B1, [3])], entries=[(0, 0), (1, 0)])
    unit = read_system_unit(data)
    assert unit.blocks[0].relocs == (Reloc(0xD0, 0, 0, 7), Reloc(0xD0, 0, 0, 1))  # file order
    assert unit.blocks[1].relocs == (Reloc(0xD0, 0, 0, 3),)
    assert unit.blocks[0].fixups == [1, 2, 7, 8]


@pytest.mark.parametrize("sig", ["TPU0", "TPU5", "TPU6", "TPU9", "TPUQ"])
def test_nonzero_reloc_unit_byte_raises(sig):
    """The record's first (unit?) byte is not kept by Reloc: any value but the measured one
    (0; TPU0 0x40) must raise, not be dropped."""
    data = bytearray(_tpu(sig, blocks=[(B0, [1, 7])], entries=[(0, 0)]))
    rec = _reloc_rec(sig, (0xD0, 0, 0, 7))
    at = bytes(data).index(rec)
    data[at] = 0x01
    with pytest.raises(TpuError, match="unit"):
        read_system_unit(bytes(data))
    data[at] = rec[0]
    assert read_system_unit(bytes(data)).blocks[0].relocs[1] == Reloc(0xD0, 0, 0, 7)


@pytest.mark.parametrize("bad", [b"TPU1", b"TPU4"])
def test_bad_signature_raises(bad):
    data = bytearray(_tpu(blocks=[(B0, [])], entries=[(0, 0)]))
    data[0:4] = bad
    with pytest.raises(TpuError, match="signature"):
        read_system_unit(bytes(data))


def test_signatures_and_entry_record_size():
    assert SIGNATURES == ("TPU0", "TPU5", "TPU6", "TPU9", "TPUQ")
    assert [entry_record_size(s) for s in SIGNATURES] == [4, 4, 4, 8, 8]


@pytest.mark.parametrize("sig", ["TPU0", "TPU5", "TPU6", "TPU9", "TPUQ"])
def test_synthetic_unit_end(sig):
    """unit_end is the aligned end of the unit's last area, from any base offset."""
    unit = _tpu(sig, blocks=[(B0, [1, 7]), (B1, [])], entries=[(0, 0), (1, 3)],
                consts=b"\x01\x02\x03")
    assert unit_end(unit) == len(unit)
    tpl = b"\x00" * 0x20 + unit + b"TPU?"
    assert unit_end(tpl, 0x20) == 0x20 + len(unit)
    with pytest.raises(TpuError, match="signature"):
        unit_end(tpl, 0)


def test_tpu6_entry_table_not_whole_records_raises():
    # reserved record + one entry = 8 bytes; move the block map back 2 -> a 6-byte table
    data = bytearray(_tpu("TPU6", blocks=[(B0, [])], entries=[(0, 0)]))
    ent_ofs, blk_ofs = struct.unpack_from("<2H", data, 0x0C)
    assert blk_ofs - ent_ofs == 8
    struct.pack_into("<H", data, 0x0E, blk_ofs - 2)
    with pytest.raises(TpuError, match="entry table"):
        read_system_unit(bytes(data))


@pytest.mark.parametrize("sig", ["TPU0", "TPU5", "TPU6", "TPU9", "TPUQ"])
def test_offset_past_end_raises(sig):
    data = bytearray(_tpu(sig, blocks=[(B0, [])], entries=[(0, 0)]))
    struct.pack_into("<H", data, 0x0E, 0x9999)
    with pytest.raises(TpuError, match="0x9999"):
        read_system_unit(bytes(data))


@pytest.mark.parametrize("sig", ["TPU0", "TPU5", "TPU6", "TPU9", "TPUQ"])
def test_truncated_code_raises(sig):
    data = _tpu(sig, blocks=[(B0, []), (B1, [])], entries=[(0, 0)])
    with pytest.raises(TpuError, match="0x"):
        read_system_unit(data[:0x80])


@pytest.mark.parametrize("sig", ["TPU0", "TPU5", "TPU6", "TPU9", "TPUQ"])
def test_reloc_size_not_a_multiple_raises(sig):
    """A block's reloc byte count must be a whole number of fixup records (6 bytes for TPU0,
    8 for the rest)."""
    data = bytearray(_tpu(sig, blocks=[(B0, [])], entries=[(0, 0)], pad=b"\x00" * 32))
    he, cs, cz, rz = _LAYOUT[sig]
    size = _reloc_size(sig) + 1
    struct.pack_into("<H", data, rz, size)
    blk_ofs = struct.unpack_from("<H", data, 0x0C if sig in ("TPU0", "TPU5") else 0x0E)[0]
    struct.pack_into("<H", data, blk_ofs + 4, size)
    with pytest.raises(TpuError, match="multiple"):
        read_system_unit(bytes(data))


def test_first_unit_not_system_raises():
    data = _tpu(name=b"OVERLAY", blocks=[(B0, [])], entries=[(0, 0)])
    with pytest.raises(TpuError, match="System"):
        read_system_unit(data)


def test_entry_offset_outside_block_raises():
    data = _tpu(blocks=[(B0, [])], entries=[(0, 12)])
    with pytest.raises(TpuError, match="0xc"):
        read_system_unit(data)


def test_entry_block_word_out_of_range_raises():
    data = _tpu(blocks=[(B0, [])], entries=[(5, 0)])
    with pytest.raises(TpuError, match="0x28"):
        read_system_unit(data)


def test_fixup_past_block_end_raises():
    data = _tpu(blocks=[(B0, [11])], entries=[(0, 0)])
    with pytest.raises(TpuError, match="fixup"):
        read_system_unit(data)


def test_reserved_record_not_dummy_raises():
    data = _tpu(blocks=[(B0, [])], entries=[(0, 0)], first=(0, 0))
    with pytest.raises(TpuError, match="position 0"):
        read_system_unit(data)


# --- real files (Borland inputs, never committed) ---------------------------------------

needs60 = pytest.mark.skipif(not TPL60.exists(), reason="Borland input absent")
needs70 = pytest.mark.skipif(not TPL70.exists(), reason="Borland input absent")
needs55 = pytest.mark.skipif(not TPL55.exists(), reason="Borland input absent")
needs50 = pytest.mark.skipif(not TPL50.exists(), reason="Borland input absent")
needs40 = pytest.mark.skipif(not TPL40.exists(), reason="Borland input absent")


@needs40
def test_tpu0_units_chain():
    """Every unit's end (from its own header) is the next unit's signature; the last unit ends
    at the file length. Six units: SYSTEM, PRINTER, DOS, CRT, TURBO3, GRAPH3."""
    data = TPL40.read_bytes()
    starts = [0]
    while (end := unit_end(data, starts[-1])) < len(data):
        assert data[end:end + 4] == b"TPU0", hex(end)
        starts.append(end)
    assert end == len(data) == 36816
    assert starts == [0, 0x43A0, 0x4500, 0x5950, 0x6970, 0x6FB0]


@needs40
def test_tpu0_system_entries():
    unit = read_system_unit(TPL40.read_bytes())
    assert unit.signature == "TPU0"
    assert len(unit.blocks) == 34
    assert len(unit.entries) == 152
    assert [e.index for e in unit.entries] == list(range(1, 153))
    assert all(e.block is not None for e in unit.entries)
    assert sum(b.size for b in unit.blocks) == 0x2AC1
    assert sum(len(b.relocs) for b in unit.blocks) == 510  # 0xBF4 bytes of 6-byte records
    assert all(r.target == 0 for b in unit.blocks for r in b.relocs)  # TPU0 has no target word
    assert (unit.entries[0].block, unit.entries[0].offset) == (0, 0)


@needs40
def test_tpu0_reloc_ref_kinds():
    """TPU0 has one value word per record. 0x00: a byte offset into the 4-byte entry table (a
    valid entry index); 0x50: an offset inside the record's own block. Every System record's
    first byte is 0x40 (read_system_unit raises otherwise)."""
    unit = read_system_unit(TPL40.read_bytes())
    kinds = {0x00: 0, 0x50: 0}
    for b in unit.blocks:
        for r in b.relocs:
            if r.type == 0x00:
                assert r.ref % 4 == 0 and 1 <= r.ref // 4 <= len(unit.entries), (b.index, r)
            elif r.type == 0x50:
                assert r.ref < b.size, (b.index, r)
            kinds[r.type] = kinds.get(r.type, 0) + 1
    assert kinds == {0x00: 130, 0x40: 121, 0x50: 57, 0x90: 199, 0xA0: 3}


def _walk_tpu0_relocs(data, reloc_at):
    """(records, first bytes seen, records breaking patch + 2 <= block size) for 6-byte
    records read from reloc_at, blocks in block-map order (block map +0x0C..+0x0E, records
    (0, size, reloc bytes, 0))."""
    blk_ofs, ent_ofs = struct.unpack_from("<2H", data, 0x0C)
    n, firsts, bad, pos = 0, set(), 0, reloc_at
    for o in range(blk_ofs, ent_ofs, 8):
        _, size, rbytes, _ = struct.unpack_from("<4H", data, o)
        for r in range(pos, pos + rbytes, 6):
            first, _, _, patch = struct.unpack_from("<BBHH", data, r)
            n += 1
            firsts.add(first)
            bad += patch + 2 > size
        pos += rbytes
    return n, firsts, bad


@pytest.mark.skipif(not GRAPH40.exists(), reason="Borland input absent")
def test_tpu0_graph_tpu():
    """GRAPH.TPU is a standalone TPU0 unit. It is the only 4.0 unit with typed consts (+0x1A =
    0x211), so it alone pins the const-size word and the area order: relocs right after the
    code, consts last (as TPU5)."""
    data = GRAPH40.read_bytes()
    assert data[:4] == b"TPU0"
    assert unit_end(data) == len(data) == 0x6A30
    he, cs, rz, cz = (struct.unpack_from("<H", data, o)[0] for o in (0x14, 0x16, 0x18, 0x1A))
    assert cz == 0x211
    code = _align(he)
    # relocs first: clean; consts first: 302 of the 697 records break the size rule
    assert _walk_tpu0_relocs(data, _align(code + cs)) == (697, {0x40, 0x42}, 0)
    n, _, bad = _walk_tpu0_relocs(data, _align(_align(code + cs) + cz))
    assert (n, bad) == (697, 302)


@needs50
def test_tpu5_units_chain():
    """Every unit's end (from its own header) is the next unit's signature; the last unit ends
    at the file length. Five units: SYSTEM, OVERLAY, CRT, DOS, PRINTER."""
    data = TPL50.read_bytes()
    starts = [0]
    while (end := unit_end(data, starts[-1])) < len(data):
        assert data[end:end + 4] == b"TPU5", hex(end)
        starts.append(end)
    assert end == len(data)
    assert starts == [0, 0x7430, 0x8050, 0x8F90, 0xA690]


@needs50
def test_tpu5_system_entries():
    unit = read_system_unit(TPL50.read_bytes())
    assert unit.signature == "TPU5"
    assert len(unit.blocks) == 38
    assert len(unit.entries) == 158
    assert [e.index for e in unit.entries] == list(range(1, 159))
    assert all(e.block is not None for e in unit.entries)
    assert sum(b.size for b in unit.blocks) == 0x5354
    assert sum(len(b.relocs) for b in unit.blocks) == 535
    assert (unit.entries[0].block, unit.entries[0].offset) == (0, 0)


@needs50
@needs55
def test_tp50_block0_starts_like_tp55():
    """InitTurbo's first 16 bytes agree across 5.0 and 5.5 (both files read at run time)."""
    u50 = read_system_unit(TPL50.read_bytes())
    u55 = read_system_unit(TPL55.read_bytes())
    assert u50.blocks[0].code[:16] == u55.blocks[0].code[:16]


@needs55
def test_tp55_system():
    unit = read_system_unit(TPL55.read_bytes())
    assert unit.signature == "TPU6"
    assert len(unit.blocks) == 39
    assert len(unit.entries) == 164
    assert [e.index for e in unit.entries] == list(range(1, 165))
    assert all(e.block is not None for e in unit.entries)
    assert sum(b.size for b in unit.blocks) == 0x549B
    assert sum(len(b.relocs) for b in unit.blocks) == 540
    assert (unit.entries[0].block, unit.entries[0].offset) == (0, 0)


@needs55
@needs60
def test_tp55_block0_starts_like_tp60():
    """InitTurbo's first 16 bytes agree across 5.5 and 6.0 (both files read at run time)."""
    u55 = read_system_unit(TPL55.read_bytes())
    u60 = read_system_unit(TPL60.read_bytes())
    assert u55.blocks[0].code[:16] == u60.blocks[0].code[:16]


@pytest.mark.parametrize("tpl", [TPL50, TPL55, TPL60])
def test_reloc_ref_kinds(tpl):
    """Types 0x00/0x10 reference an entry record; 0x50/0x60 reference their own block's record.
    Types 0x90, 0xA0, 0xD0 (and 7.0's 0x20) are undecoded and not checked here."""
    if not tpl.exists():
        pytest.skip("Borland input absent")
    unit = read_system_unit(tpl.read_bytes())
    size = entry_record_size(unit.signature)
    n_entry = n_self = 0
    for b in unit.blocks:
        for r in b.relocs:
            if r.type in (0x00, 0x10):
                assert r.ref % size == 0, (b.index, r)
                assert 1 <= r.ref // size <= len(unit.entries), (b.index, r)
                assert r.target == 0, (b.index, r)
                n_entry += 1
            elif r.type in (0x50, 0x60):
                assert r.ref == 8 * b.index, (b.index, r)
                n_self += 1
    assert n_entry and n_self


@needs60
def test_tp60_system():
    unit = read_system_unit(TPL60.read_bytes())
    assert unit.signature == "TPU9"
    assert len(unit.entries) == 164
    assert len(unit.blocks) == 39
    assert sum(b.size for b in unit.blocks) == 21585
    assert [e.index for e in unit.entries] == list(range(1, 165))
    # Index base: 1-based index == table position (position 0 is reserved).
    # TP6 index 9 is LongInt Abs, a 15-byte routine at the tail of LongMul's block;
    # index 10 (Sqr) falls into LongMul (index 5) four bytes later.
    e5, e9, e10 = (unit.entries[i - 1] for i in (5, 9, 10))
    assert (e9.block, e9.offset) == (18, 0xA5)
    assert unit.blocks[18].size - e9.offset == 15
    assert (e10.block, e10.offset) == (18, 0)
    assert (e5.block, e5.offset) == (18, 4)


@needs60
def test_tp60_reloc_records():
    unit = read_system_unit(TPL60.read_bytes())
    assert sum(len(b.relocs) for b in unit.blocks) == 533
    assert {r.type for b in unit.blocks for r in b.relocs} == \
        {0x00, 0x10, 0x50, 0x60, 0x90, 0xA0, 0xD0}
    for b in unit.blocks:
        assert b.fixups == sorted({p for r in b.relocs for p in (r.patch, r.patch + 1)}), b.index


@needs70
def test_tp70_system():
    unit = read_system_unit(TPL70.read_bytes())
    assert unit.signature == "TPUQ"
    assert len(unit.entries) >= 154
    assert len(unit.entries) == 187
    assert sum(b.size for b in unit.blocks) == 22755
    # SYSTEM.PAS externals 5-8 are {LONG} (LongMul first), 9 {LOVF}, 10 {ERRC}.
    blocks = [unit.entries[i - 1].block for i in range(5, 11)]
    assert blocks[:4] == [28] * 4 and blocks[4] == 29 and blocks[5] not in (28, 29)
    assert unit.entries[4].offset == 0


@pytest.mark.parametrize("tpl", [TPL50, TPL55, TPL60, TPL70])
def test_second_unit_is_not_system(tpl):
    if not tpl.exists():
        pytest.skip("Borland input absent")
    data = tpl.read_bytes()
    second = data.index(data[:4], 0x7000)
    with pytest.raises(TpuError, match="System"):
        read_system_unit(data[second:])


def _system_start(map_path):
    for line in map_path.read_text("ascii").splitlines():
        m = re.match(r"^\s*([0-9A-F]{5})H [0-9A-F]{5}H [0-9A-F]{5}H (\S+)\s+CODE", line)
        if m and m.group(2).upper() == "SYSTEM":
            return int(m.group(1), 16)
    raise AssertionError("no System CODE segment in map")


def _exe_image(exe_path):
    exe = exe_path.read_bytes()
    return exe[struct.unpack_from("<H", exe, 8)[0] * 16:]


CASES = [(TPL60, WORK60, OVL / "ent60.csv"), (TPL70, WORK70, OVL / "ent70.csv")]


@pytest.mark.parametrize("tpl,work,entcsv", CASES)
def test_code_matches_exe(tpl, work, entcsv):
    """Every linked block's TPU bytes equal the EXE's, except at fixup bytes."""
    if not (tpl.exists() and (work / "OVERLAP.EXE").exists() and entcsv.exists()):
        pytest.skip("Borland input absent")
    unit = read_system_unit(tpl.read_bytes())
    image = _exe_image(work / "OVERLAP.EXE")
    sys_start = _system_start(work / "OVERLAP.MAP")
    placed = {}
    for r in csv.DictReader(entcsv.open()):
        e = unit.entries[int(r["entry_index"]) - 1]
        assert e.block == int(r["block"])
        placed[e.block] = int(r["seg_offset"], 16) - e.offset
    assert len(placed) >= 30
    for bi, start in placed.items():
        blk = unit.blocks[bi]
        linked = image[sys_start + start: sys_start + start + blk.size]
        diffs = {i for i in range(blk.size) if blk.code[i] != linked[i]}
        assert diffs <= set(blk.fixups), f"block {bi}: unexplained bytes {sorted(diffs - set(blk.fixups))}"
    # Entry 1 (InitTurbo): the first 16 code bytes equal the EXE's with fixup bytes masked.
    e1 = unit.entries[0]
    blk = unit.blocks[e1.block]
    at = sys_start + placed[e1.block] + e1.offset
    mask = set(blk.fixups)
    assert [None if e1.offset + i in mask else blk.code[e1.offset + i] for i in range(16)] == \
        [None if e1.offset + i in mask else image[at + i] for i in range(16)]


BUILD50 = ROOT / "local" / "build" / "50"


def _system_segment(map_path):
    """(start, length) of the System CODE segment in a TPC detailed map."""
    for line in map_path.read_text("ascii").splitlines():
        m = re.match(r"^\s*([0-9A-F]{5})H [0-9A-F]{5}H ([0-9A-F]{5})H (\S+)\s+CODE", line)
        if m and m.group(3).upper() == "SYSTEM":
            return int(m.group(1), 16), int(m.group(2), 16)
    raise AssertionError("no System CODE segment in map")


@needs50
def test_tp50_probes_place_every_system_entry():
    """TPU5 extents checked against the 5.0 probes (scripts/tpprobes 50).

    Per probe, independently of the TPU: the map's System segment length equals the summed
    sizes of the blocks placed in it, and every placed block's TPU bytes equal the EXE's
    except at fixup bytes. Across the probes the placed entries and blocks are exactly the
    TPU's 158 entries and 38 blocks."""
    probes = sorted(p for p in BUILD50.glob("*") if (p / "ENTRIES.csv").exists())
    if not probes:
        pytest.skip("5.0 probes not built (scripts/tpprobes 50)")
    unit = read_system_unit(TPL50.read_bytes())
    all_entries, all_blocks = set(), set()
    for d in probes:
        rows = list(csv.DictReader((d / "ENTRIES.csv").open()))
        exe = next(d.glob("*.EXE"))
        start, length = _system_segment(exe.with_suffix(".MAP"))
        image = _exe_image(exe)
        placed = {}
        for r in rows:
            e = unit.entries[int(r["index"]) - 1]
            assert e.block == int(r["block"]), (d.name, r)
            assert int(r["linked_size"]) == unit.blocks[e.block].size, (d.name, r)
            at = int(r["address"].split(":")[1], 16) - e.offset
            assert placed.setdefault(e.block, at) == at, (d.name, r)
            all_entries.add(e.index)
        assert sum(unit.blocks[b].size for b in placed) == length, d.name
        for bi, at in placed.items():
            blk = unit.blocks[bi]
            linked = image[start + at:start + at + blk.size]
            diffs = {i for i in range(blk.size) if blk.code[i] != linked[i]}
            assert diffs <= set(blk.fixups), (d.name, bi, sorted(diffs - set(blk.fixups)))
        all_blocks |= placed.keys()
    assert all_entries == set(range(1, 159))
    assert all_blocks == set(range(38))
