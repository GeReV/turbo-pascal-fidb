"""tpu: read the System unit's entry-point table and code blocks from a TURBO.TPL.

Why it exists: the System unit's TPU knows every RTL routine by entry index and code block,
independently of any probe EXE. Its blocks are what a probe links, so they let the pipeline
place and name System routines the probe never reached. Anything out of range raises
TpuError carrying the offending (hex) offset; a partial table is never returned.

A TPL is a concatenation of TPUs; System is the first. Only the first unit is read, and
every offset below is relative to its start (offset 0 of the TPL).

Format facts, pinned 2026-12-08 against `local/tp/60-1990/TURBO.TPL` (TP 6.0, `TPU9`) and
`local/tp/70/TURBO.TPL` (TP 7.0, `TPUQ`), plus the OVERLAP probe
built from the same source under both; `TPU6` (5.5) on
2026-12-09 and `TPU5` (5.0) on 2026-12-12 against `local/tp/55|50/TURBO.TPL`; `TPU0` (4.0) on
2026-12-13 against `local/tp/40/TURBO.TPL` (six units) and the standalone `GRAPH.TPU`, plus a
one-statement program compiled by TPC 4.0 (`TPC /$T+`, map by TPMAP):

Header (little-endian words)
  +0x00  4-byte signature: `TPU0` (4.0), `TPU5` (5.0), `TPU6` (5.5), `TPU9` (6.0) or `TPUQ`
         (7.0).
         Anything else raises.
  +0x08  offset of the unit's own name record: 2 bytes, 1 type byte, then a length-prefixed
         name. TPU5 has no type byte there: 2 bytes, the length-prefixed name, then the type
         byte (all five units of the 5.0 TPL). TPU0 is the same (`SYSTEM` at 0x661, then 'Z';
         all six 4.0 units and GRAPH.TPU). Measured: `SYSTEM` (4.0, 5.0, 5.5, 6.0), `System`
         (7.0); the second unit in every TPL from 5.0 on is `OVERLAY`/`Overlay`, used as the
         negative control (4.0 has no Overlay unit: SYSTEM, PRINTER, DOS, CRT, TURBO3,
         GRAPH3). Compared case-insensitively.
  +0x0C  entry-point table, +0x0E block map, +0x10 end of the block map. The entry table
         runs from +0x0C to +0x0E. Block-map records are 8 bytes; entry records are 4 bytes
         in TPU5/TPU6 and 8 bytes in TPU9/TPUQ (see entry_record_size).
         TPU5 SWAPS the two tables: +0x0C block map, +0x0E entry table, +0x10 end of the
         entry table (5.0 System: 0x9E8, 0xB18, 0xD94 = 38 block records, then 159 entry
         records). Read the other way round, the block map is not a whole number of records.
         TPU0 swaps them the same way (4.0 System: 0x7FA, 0x90A, 0xB6E = 34 block records, then
         153 entry records; +0x10..+0x12 = 0xCCE holds the SYSTEM.PAS and 33 .OBJ file names).
  The remaining words depend on the signature (TPU0 sits two words lower than TPU5, TPU5
  one word lower than TPU6, TPU6 one word lower than TPU9, and 7.0 adds header fields):
                    TPU0   TPU5   TPU6   TPU9   TPUQ
    header end      0x14   0x18   0x1A   0x1C   0x1E   (end of the symbol/header area)
    code size       0x16   0x1A   0x1C   0x1E   0x22
    typed-const     0x1A   0x1E   0x1E   0x20   0x24
    reloc size      0x18   0x1C   0x20   0x22   0x26
  TPU0 (4.0 System: +0x12 == +0x14 == 0xCCE, +0x16 0x2AC1, +0x18 0xBF4, +0x1A 0, +0x1C 0x249).
  +0x1C (not read) is the data size: 0x249 = 585, TPC's "585 bytes data" for a program using
  only System, and TPMAP's DATA segment length. The reloc-size word is pinned by the block-map
  reloc sum (0xBF4), the typed-const word only by GRAPH.TPU, the one 4.0 unit with typed consts
  (+0x1A 0x211; the TPL's six units all have 0 there): see tests/test_tpu.py::test_tpu0_graph_tpu.
  TPU5 stores the reloc size BEFORE the typed-const size (5.0 System: +0x1C 0x10B8 equals the
  block-map reloc sum, +0x1E 0x3C).
  In every System unit the header-end word equals the word before it (6.0: +0x1A == +0x1C
  == 0x1371; 7.0: +0x1C == +0x1E == 0x176C; 5.5: +0x18 == +0x1A == 0x10E7; 5.0: +0x16 ==
  +0x18 == 0xFC4), so which of the two is the true base is not discriminated by this data.
  Checked: block sizes sum to the code-size word (6.0: 0x5451 = 21585; 7.0: 0x58E3 =
  22755; 5.5: 0x549B; 5.0: 0x5354; 4.0: 0x2AC1) and block reloc sizes sum to the reloc-size
  word (0x10A8; 0x11F8; 5.5: 0x10E0 = 540 records; 5.0: 0x10B8 = 535 records; 4.0: 0xBF4 = 510
  six-byte records). Both sums also hold in every other 4.0 unit and in GRAPH.TPU.

Areas after the header, each starting on a 16-byte boundary:
  code    = align16(header end)        6.0: 0x1380   7.0: 0x1770   5.5: 0x10F0   5.0: 0xFD0
  consts  = align16(code + code size)
  relocs  = align16(consts + const size)
  end     = align16(relocs + reloc size)  == the next unit's signature in all three TPLs
            (5.5: 0x76B0, unit OVERLAY)
  TPU5 puts the relocs FIRST: relocs = align16(code + code size), consts = align16(relocs +
  reloc size), end = align16(consts + const size). Measured on 5.0 System: with relocs at
  0x6330 every block's records keep patch + 2 <= size and the 0x50/0x60 self-reference rule;
  with consts first (relocs at 0x6370) 75 records break those rules; and the 0x3C bytes at
  0x73F0 equal 5.5's typed consts. unit_end() gives every 5.0 unit's end as the next unit's
  signature (0x7430 OVERLAY, 0x8050 CRT, 0x8F90 DOS, 0xA690 PRINTER) and the last as the file
  length (0xA810).
  TPU0 also puts the relocs first. Measured on GRAPH.TPU (relocs 0x1056, consts 0x211): read at
  align16(code + code size) = 0x57B0, all 697 records keep patch + 2 <= size and a first byte
  of 0x40 or 0x42; read after the consts, 302 break the size rule. unit_end() gives every 4.0
  unit's end as the next unit's signature (0x43A0 PRINTER, 0x4500 DOS, 0x5950 CRT, 0x6970
  TURBO3, 0x6FB0 GRAPH3), the last as the file length (0x8FD0), and GRAPH.TPU's as its length
  (0x6A30). 4.0 System's code area starts at 0xCD0.
  Code blocks are laid out back to back in block-map order: block i starts at
  code + sum(size of blocks 0..i-1). Found by searching the TPL for a fixup-free run of
  InitTurbo's bytes from OVERLAP.EXE (6.0: found once, at 0x1389 = code + 9).
  4.0: the compiled program links System blocks 0, 1, 12, 18, 19 and 23; their sizes sum to
  the EXE's System segment length (0x869) and each is found once there, block 0 at offset 0,
  with every differing byte at a fixup's patch or patch+1 (240 bytes, none unexplained).

Block-map record: (0, size, reloc bytes, 0xFFFF); TPU5 and TPU0: (0, size, reloc bytes, 0).
  Words 0
  and 3 are constant within each format and are not read.
  The block's fixups are the next `reloc bytes / 8` records of the reloc area, blocks in order.

Entry record: TPU9/TPUQ (0, 0, block-map offset, offset in block); words 0 and 1 are zero
  in every record of both files. TPU6 (5.5) and TPU5 (5.0) drop the two zero words:
  (block-map offset, offset in block), 4 bytes; TPU0 (4.0) likewise. Block word 0xFFFF marks
  a dummy (Entry.block = None, offset kept raw). Table position 0 is a reserved dummy
  (FFFF/FFFF) in every format and is not an entry.
  INDEX RULE: Entry.index (1-based, as SYSTEM.PAS counts) == table position. So 6.0 has
  165 records = 164 entries, 7.0 188 = 187, 5.5 165 = 164 (39 blocks, no dummies), 5.0
  159 = 158 (38 blocks, no dummies; entry 1 = block 0 offset 0, whose first 16 bytes equal
  5.5's InitTurbo), 4.0 153 records = 1 reserved dummy + 152 entries (34 blocks; no entry
  is a dummy; entry 1 = block 0 offset 0, the compiled program's System segment start).
  For 4.0 the rule is carried over, not checked against SYSTEM.PAS numbering; what is
  checked is that the 19 entry-ref fixups in the linked blocks resolve, with index =
  ref // 4, to the routine the EXE calls.
  Verified by:
    - entry 1 = block 0 offset 0 = InitTurbo, the EXE's System segment start;
    - 7.0 entries 5-8 share one block (28), 9 is block 29, 10 another block: SYSTEM.PAS's
      5-8 `{LONG}` (LongMul first, at offset 0), 9 `{LOVF}` LongMulOvf, 10 `{ERRC}` Overflow;
    - 6.0 index 9 = block 18 offset 0xA5, the last 15 bytes of that block, which disassemble
      to a LongInt negate-if-negative ending in RETF (Abs); index 10 = offset 0, a 4-byte
      register move falling into LongMul = index 5 at offset 4 (Sqr). Position+1 would put
      index 9 at offset 0x99, mid-routine.

Fixup (reloc) record, 8 bytes: (byte unit?, byte type, word ref, word target, word patch).
  TPU0 records are 6 bytes: (byte unit?, byte type, word value, word patch), no target word;
  Reloc keeps the value as `ref` and target 0. The first byte is 0x40 in all 510 records of
  4.0 System (other units also use 0x42 and 0x44: other units, undecoded); read_system_unit
  raises on anything else. TPU0's value word does NOT mean what TPU5's ref does. On the six
  linked blocks (138 records), the word the EXE holds at patch is:
    0x00  entry k's System offset - (patch address + 2), k = value // 4 (a rel16 call);
    0x40  value - (patch + 2): a rel16 jump/call to offset `value` in the same block;
    0x50  the block's placement + value: an absolute near offset into the same block;
    0x90  value: an offset in DATA (0x200 = PrefixSeg, as TPMAP names it);
    0xA0  the DATA segment's paragraph (value 0x239 in all three).
  So a 4.0 record compares equal to a 5.0 one only when type and meaning agree (0x00 entry
  refs: same ref; 5.0's 0x50 keeps the offset in target and 8 * block in ref).
  The first byte is 0 in every record of the 5.0, 5.5, 6.0 and 7.x System units; Reloc does not
  keep it, so a non-zero value raises TpuError rather than being silently dropped.
  `patch` is the byte offset within the block of the 16-bit word the linker writes.
  Type bytes seen: 6.0, 5.5 and 5.0 0x00, 0x10, 0x50, 0x60, 0x90, 0xA0, 0xD0; 7.0 has 0x20
  and no 0x60. Measured on 5.0, 5.5 and 6.0 (tests/test_tpu.py::test_reloc_ref_kinds; 5.0:
  129 entry-ref records, every one in range):
    0x00, 0x10  ref is a byte offset into the entry table (a multiple of
                entry_record_size, ref // size a valid entry index), target 0;
    0x50, 0x60  ref == 8 * the record's own block index (a block-map offset).
  0x90, 0xA0, 0xD0 (and 7.0's 0x20) are UNDECODED; nothing here relies on their meaning.
  The first byte is 0 in every record of 5.0, 5.5, 6.0 (both releases) and 7.0, and is not
  kept.
  Block.relocs keeps each record as Reloc(type, ref, target, patch), in file order.
  Block.fixups lists every patched BYTE: patch and patch+1 for each record, sorted.
  Verified: for every block the probe links (6.0: 30 blocks, 7.0: 32, placed by the overlap
  scratch's ent60/ent70.csv), every byte that differs between the TPU block and the EXE lies
  at a fixup's patch or patch+1 (373 and 402 differing bytes, none unexplained). The 2-byte
  width is verified on those linked blocks only; unlinked blocks may carry wider patches.
"""
import struct
from dataclasses import dataclass
from typing import NamedTuple

SIGNATURES = ("TPU0", "TPU5", "TPU6", "TPU9", "TPUQ")
# signature -> (header end, code size, typed-const size, reloc size) word offsets
_LAYOUT = {"TPU0": (0x14, 0x16, 0x1A, 0x18), "TPU5": (0x18, 0x1A, 0x1E, 0x1C),
           "TPU6": (0x1A, 0x1C, 0x1E, 0x20),
           "TPU9": (0x1C, 0x1E, 0x20, 0x22), "TPUQ": (0x1E, 0x22, 0x24, 0x26)}
_OLD = ("TPU0", "TPU5")  # swapped tables, no type byte before the name, relocs before consts
_NAME = 0x08
_REC = 8  # block-map records, every signature; fixup records except TPU0's
_REC0 = 6  # TPU0 fixup records: no target word
_SELF0 = 0x40  # TPU0 fixup first byte, in every System record (0 in the other formats)
_DUMMY = 0xFFFF


class TpuError(ValueError):
    pass


def entry_record_size(signature: str) -> int:
    """Bytes per entry-table record: 4 for TPU0/TPU5/TPU6, 8 for TPU9/TPUQ. An entry-ref fixup's
    `ref` is a byte offset into the entry table, so ref // entry_record_size(sig) is the index."""
    if signature not in _LAYOUT:
        raise TpuError(f"bad TPU signature {signature!r}; expected one of {SIGNATURES}")
    return 4 if signature in ("TPU0", "TPU5", "TPU6") else 8


class Reloc(NamedTuple):
    """One fixup record of a block (module doc); patch is the byte offset in the block.
    TPU0 records have no target word: target is 0 and ref is the record's one value word."""
    type: int
    ref: int
    target: int
    patch: int


@dataclass(frozen=True)
class Block:
    index: int
    size: int
    code: bytes
    fixups: list[int] | None  # patched byte offsets within the block; None if not found
    relocs: tuple[Reloc, ...] = ()  # the block's fixup records, in file order


@dataclass(frozen=True)
class Entry:
    index: int          # 1-based, as SYSTEM.PAS counts; == entry-table position
    block: int | None   # None for a dummy entry (block word 0xFFFF)
    offset: int


@dataclass(frozen=True)
class SystemUnit:
    signature: str
    blocks: list[Block]
    entries: list[Entry]


def _align(n: int) -> int:
    return (n + 15) & ~15


class _Reader:
    def __init__(self, data: bytes):
        self.data = data

    def need(self, ofs: int, n: int, what: str) -> None:
        if ofs < 0 or ofs + n > len(self.data):
            raise TpuError(f"{what} at {ofs:#x} (+{n:#x}) is past the end of the data "
                           f"({len(self.data):#x} bytes)")

    def word(self, ofs: int, what: str) -> int:
        self.need(ofs, 2, what)
        return struct.unpack_from("<H", self.data, ofs)[0]

    def recs(self, start: int, stop: int, fmt: str, what: str) -> list[tuple[int, ...]]:
        size = struct.calcsize(fmt)
        if stop < start or (stop - start) % size:
            raise TpuError(f"{what} {start:#x}..{stop:#x} is not a whole number of "
                           f"{size}-byte records")
        self.need(start, stop - start, what)
        return [struct.unpack_from(fmt, self.data, o) for o in range(start, stop, size)]


class _Areas(NamedTuple):
    code: int        # unit-relative offsets of the code, reloc and typed-const areas
    code_size: int
    reloc: int
    reloc_size: int
    const: int
    const_size: int
    end: int         # align16 of the last area's end: the next unit's offset


def _signature(r: _Reader, base: int) -> str:
    r.need(base, 4, "signature")
    sig = r.data[base:base + 4].decode("latin-1")
    if sig not in _LAYOUT:
        raise TpuError(f"bad TPU signature {r.data[base:base + 4]!r} at {base:#x}; expected "
                       f"one of {SIGNATURES}")
    return sig


def _areas(r: _Reader, sig: str) -> _Areas:
    """The area offsets from the header words of the unit at the start of r.data."""
    he_w, cs_w, cz_w, rz_w = _LAYOUT[sig]
    header_end = r.word(he_w, "header-end word")
    code_size = r.word(cs_w, "code-size word")
    const_size = r.word(cz_w, "typed-const-size word")
    reloc_size = r.word(rz_w, "reloc-size word")
    code = _align(header_end)
    if sig in _OLD:
        reloc = _align(code + code_size)
        const = _align(reloc + reloc_size)
        end = _align(const + const_size)
    else:
        const = _align(code + code_size)
        reloc = _align(const + const_size)
        end = _align(reloc + reloc_size)
    return _Areas(code, code_size, reloc, reloc_size, const, const_size, end)


def unit_end(tpl: bytes, start: int = 0) -> int:
    """The offset just past the unit that starts at `start` in a TPL (any unit, not only
    System): where the next unit's signature is, or the file length after the last one."""
    sig = _signature(_Reader(tpl), start)
    r = _Reader(tpl[start:])
    a = _areas(r, sig)
    r.need(0, a.end, "unit end")
    return start + a.end


def read_system_unit(tpl: bytes) -> SystemUnit:
    r = _Reader(tpl)
    sig = _signature(r, 0)
    _, cs_w, _, rz_w = _LAYOUT[sig]

    name_ofs = r.word(_NAME, "unit-name offset")
    len_at = name_ofs + (2 if sig in _OLD else 3)  # TPU0/5: no type byte before the length
    r.need(len_at, 1, "unit-name length")
    n = tpl[len_at]
    r.need(len_at + 1, n, "unit name")
    name = tpl[len_at + 1:len_at + 1 + n].decode("latin-1")
    if name.upper() != "SYSTEM":
        raise TpuError(f"first unit is {name!r} (name at {name_ofs:#x}), not System")

    w0, w1, w2 = (r.word(o, "header") for o in (0x0C, 0x0E, 0x10))
    if sig in _OLD:
        blk_ofs, ent_ofs, ent_end = w0, w1, w2
        blk_end = ent_ofs
    else:
        ent_ofs, blk_ofs, blk_end = w0, w1, w2
        ent_end = blk_ofs
    ent_size = entry_record_size(sig)
    # keep only (block word, offset): TPU9/TPUQ's two leading words are always zero
    ent_recs = [rec[-2:] for rec in r.recs(ent_ofs, ent_end, "<2H" if ent_size == 4 else "<4H",
                                           "entry table")]
    blk_recs = r.recs(blk_ofs, blk_end, "<4H", "block map")
    if not ent_recs or ent_recs[0] != (_DUMMY, _DUMMY):
        raise TpuError(f"entry table at {ent_ofs:#x}: position 0 is not the reserved "
                       f"FFFF/FFFF record")

    areas = _areas(r, sig)
    code_size, reloc_size = areas.code_size, areas.reloc_size
    if sum(b[1] for b in blk_recs) != code_size:
        raise TpuError(f"block sizes sum to {sum(b[1] for b in blk_recs):#x}, header word "
                       f"{cs_w:#x} says code size {code_size:#x}")
    if sum(b[2] for b in blk_recs) != reloc_size:
        raise TpuError(f"block reloc sizes sum to {sum(b[2] for b in blk_recs):#x}, header "
                       f"word {rz_w:#x} says reloc size {reloc_size:#x}")
    code_ofs, reloc_ofs = areas.code, areas.reloc
    r.need(code_ofs, code_size, "code area")
    r.need(reloc_ofs, reloc_size, "reloc area")

    rec_size, self_b = (_REC0, _SELF0) if sig == "TPU0" else (_REC, 0)
    rec_fmt = "<BBHH" if sig == "TPU0" else "<BBHHH"
    blocks: list[Block] = []
    cpos, rpos = code_ofs, reloc_ofs
    for i, (_, size, rbytes, _) in enumerate(blk_recs):
        rec_at = blk_ofs + i * _REC
        if rbytes % rec_size:
            raise TpuError(f"block {i} (record at {rec_at:#x}): reloc size {rbytes:#x} is not "
                           f"a multiple of {rec_size}")
        relocs: list[Reloc] = []
        for k, rec in enumerate(r.recs(rpos, rpos + rbytes, rec_fmt, f"block {i} fixups")):
            unit_b, rtype, ref, patch = rec[0], rec[1], rec[2], rec[-1]
            target = rec[3] if len(rec) == 5 else 0
            if unit_b != self_b:
                # Reloc keeps no unit: a record about another unit would be read as System's
                raise TpuError(f"fixup at {rpos + k * rec_size:#x}: first (unit?) byte "
                               f"{unit_b:#04x} is not {self_b:#04x}; only that has been measured")
            if patch + 2 > size:
                raise TpuError(f"fixup at {rpos + k * rec_size:#x}: patch offset {patch:#x} + 2 "
                               f"is past block {i}'s size {size:#x}")
            relocs.append(Reloc(rtype, ref, target, patch))
        fixups = sorted({p for rec in relocs for p in (rec.patch, rec.patch + 1)})
        blocks.append(Block(index=i, size=size, code=tpl[cpos:cpos + size],
                            fixups=fixups, relocs=tuple(relocs)))
        cpos += size
        rpos += rbytes

    entries: list[Entry] = []
    for pos, (bword, off) in enumerate(ent_recs):
        if pos == 0:
            continue
        rec_at = ent_ofs + pos * ent_size
        if bword == _DUMMY:
            entries.append(Entry(index=pos, block=None, offset=off))
            continue
        if bword % _REC or bword // _REC >= len(blocks):
            raise TpuError(f"entry {pos} (record at {rec_at:#x}): block word {bword:#x} is not "
                           f"a record of the {len(blocks)}-block map")
        bi = bword // _REC
        if off >= blocks[bi].size:
            raise TpuError(f"entry {pos} (record at {rec_at:#x}): offset {off:#x} is past "
                           f"block {bi}'s size {blocks[bi].size:#x}")
        entries.append(Entry(index=pos, block=bi, offset=off))
    return SystemUnit(signature=sig, blocks=blocks, entries=entries)
