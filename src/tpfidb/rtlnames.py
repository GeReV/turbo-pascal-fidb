"""rtlnames: name 7.x System entries past SYSTEM.PAS's externals from the BP7 RTL source.

Why it exists: route B (syspas) names 7.x System entry k <= 154 from the k-th MSDOS
`external`. The TPU has more entries (7.0 and 7.01: 155-187): RTL routines the compiler or
other RTL modules reach (Terminate, NewMemory, RealAdd, ...). Round 1 measured that leaving
them unnamed costs precision (6.0 names the same code by hand, so 7.x programs got 6.0 names
that 7.x truth could not confirm). This proposes names for them, from evidence only, as
`pending` rows for data/inputs/hand-names-7x.csv; nothing is named until a reviewer marks a row
`controller+review` (`reviewed`, the same filter pattern as tiers.hand_names).

Evidence, per entry (`propose`):
  1. MODULE. TPU code block b is the b-th object file SYSTEM.PAS links for MSDOS
     (`link_modules`: its {$L} directives with {$IFDEF}/{$IFNDEF}/{$ELSE} resolved). The
     caller checks this on the externals: every external's block must be the module whose
     ASM declares it PUBLIC (measured: 154/154 for 7.0 and 7.01, 47 modules = 47 blocks).
  2a. ASM module: candidates are the module's PUBLIC names that are no external and have a
     code label (`Name:` or `Name PROC/LABEL`). Entries in the block are grouped by offset;
     the groups with only unnamed entries must be exactly as many as the candidates, and are
     paired with them in order (offset order = source order); then the whole block, known
     externals included, must have strictly increasing label lines in offset order. Any
     mismatch names nothing in that block.
  2b. OBJ-only module (no ASM shipped, e.g. the emulators EM86/EM87): an entry is named only
     when a PUBDEF of the object file has exactly its offset. The PUBDEF is upper case; the
     name takes the spelling of the RTL ASM files' EXTRN of it when there is one (E086_Entry).
An entry that aliases a named external (same offset) is left unnamed. Names are never made
up: only a PUBLIC/PUBDEF spelling can be proposed.
"""
import csv
import re
import struct
from dataclasses import dataclass
from pathlib import Path

from .tiers import REVIEWED, REVIEWERS
from .tpu import SystemUnit

HEADER = ["version", "index", "name", "evidence", "reviewer"]
VERSIONS = ("70", "701")
SOURCE = "rtl"

_COND = re.compile(r"\{\$(IFDEF|IFNDEF|ELSE|ENDIF)\b\s*(\w*)[^}]*\}", re.I)
_LINK = re.compile(r"\{\$L\s+([A-Za-z0-9_]+)\.(\w+)\s*\}", re.I)


def link_modules(text: str, defines: set[str]) -> list[str]:
    """Upper-case module stems of the active {$L} directives, in order."""
    defs = {d.upper() for d in defines}
    stack: list[bool] = []
    out = []
    for m in re.finditer(r"\{\$[^}]*\}", text):
        tok = m[0]
        c = _COND.fullmatch(tok)
        if c:
            k, sym = c[1].upper(), c[2].upper()
            if k == "IFDEF":
                stack.append(sym in defs)
            elif k == "IFNDEF":
                stack.append(sym not in defs)
            elif k == "ELSE":
                if not stack:
                    raise ValueError("{$ELSE} without {$IFDEF}")
                stack[-1] = not stack[-1]
            else:
                if not stack:
                    raise ValueError("{$ENDIF} without {$IFDEF}")
                stack.pop()
            continue
        lk = _LINK.fullmatch(tok)
        if lk and all(stack):
            out.append(lk[1].upper())
    if stack:
        raise ValueError("unterminated {$IFDEF}")
    return out


def asm_publics(text: str) -> list[str]:
    out = []
    for m in re.finditer(r"^\s*PUBLIC\s+([^;\n]+)", text, re.I | re.M):
        out += [x.strip() for x in m[1].split(",") if x.strip()]
    return out


_LABEL = re.compile(r"^([A-Za-z_@$?][\w@$?]*)(?::|\s+(?:PROC|LABEL)\b)", re.I)


def asm_code_labels(text: str) -> dict[str, tuple[str, int]]:
    """UPPER name -> (spelling, 1-based line) of code labels at column 0."""
    out: dict[str, tuple[str, int]] = {}
    for n, line in enumerate(text.splitlines(), 1):
        m = _LABEL.match(line)
        if m:
            out.setdefault(m[1].upper(), (m[1], n))
    return out


def _index(data: bytes, pos: int) -> tuple[int, int]:
    b = data[pos]
    if b & 0x80:
        return ((b & 0x7F) << 8) | data[pos + 1], pos + 2
    return b, pos + 1


def omf_publics(data: bytes) -> dict[str, int]:
    """name -> offset of every PUBDEF (0x90/0x91) record of an OMF object file."""
    out: dict[str, int] = {}
    pos = 0
    while pos + 3 <= len(data):
        typ = data[pos]
        length = struct.unpack_from("<H", data, pos + 1)[0]
        body = data[pos + 3: pos + 3 + length - 1]   # without the checksum
        if typ in (0x90, 0x91):
            q = 0
            grp, q = _index(body, q)
            seg, q = _index(body, q)
            if grp == 0 and seg == 0:
                q += 2
            while q < len(body):
                n = body[q]
                name = body[q + 1: q + 1 + n].decode("latin-1")
                q += 1 + n
                if typ == 0x90:
                    off = struct.unpack_from("<H", body, q)[0]
                    q += 2
                else:
                    off = struct.unpack_from("<I", body, q)[0]
                    q += 4
                _t, q = _index(body, q)
                out[name] = off
        if typ == 0x8A or typ == 0x8B:
            break
        pos += 3 + length
    return out


def _extrn_spellings(rtl: Path) -> dict[str, str]:
    """UPPER -> spelling of names declared EXTRN in the RTL's ASM files (an OBJ's PUBDEF is
    upper case; the ASM that uses the routine spells it as Borland wrote it). A name spelled
    two ways keeps the PUBDEF spelling."""
    seen: dict[str, set[str]] = {}
    for p in sorted(rtl.iterdir()):
        if p.suffix.upper() != ".ASM":
            continue
        for m in re.finditer(r"^\s*EXTRN\s+([^;\n]+)", p.read_bytes().decode("latin-1"), re.I | re.M):
            for item in m[1].split(","):
                n = item.split(":")[0].strip()
                if n:
                    seen.setdefault(n.upper(), set()).add(n)
    return {k: next(iter(v)) for k, v in seen.items() if len(v) == 1}


@dataclass(frozen=True)
class Proposal:
    index: int
    name: str
    module: str
    block: int
    offset: int
    where: str    # "FILE.ASM:line" or "FILE.OBJ PUBDEF NAME @offset"
    rule: str     # the block's evidence in one line


def _find(d: Path, name: str) -> Path | None:
    return next((p for p in d.iterdir() if p.name.upper() == name.upper()), None)


def propose(unit: SystemUnit, externals: list[str], modules: list[str],
            rtl: Path) -> tuple[list[Proposal], list[tuple[int, str]]]:
    """Proposals for every entry with index > len(externals), and (index, reason) for the
    entries left unnamed."""
    if len(modules) != len(unit.blocks):
        raise ValueError(f"{len(modules)} linked modules but {len(unit.blocks)} TPU blocks")
    known = {i + 1: n for i, n in enumerate(externals)}
    by_block: dict[int, list] = {}
    for e in unit.entries:
        if e.block is not None:
            by_block.setdefault(e.block, []).append(e)
    out: list[Proposal] = []
    unnamed: list[tuple[int, str]] = []
    for b, es in sorted(by_block.items()):
        todo = [e for e in es if e.index not in known]
        if not todo:
            continue
        mod = modules[b]
        groups: dict[int, list] = {}
        for e in es:
            groups.setdefault(e.offset, []).append(e)
        offs = sorted(groups)
        asm = _find(rtl, f"{mod}.ASM")
        if asm is None:
            obj = _find(rtl, f"{mod}.OBJ")
            pubs = omf_publics(obj.read_bytes()) if obj else {}
            at = {}
            for n, o in pubs.items():
                at.setdefault(o, []).append(n)
            spell = _extrn_spellings(rtl)
            for e in todo:
                raw = at.get(e.offset, [])
                names = [spell.get(n.upper(), n) for n in raw]
                if any(x.index in known for x in groups[e.offset]):
                    unnamed.append((e.index, f"aliases an external in {mod}"))
                elif len(names) == 1:
                    out.append(Proposal(e.index, names[0], mod, b, e.offset,
                                        f"{mod}.OBJ PUBDEF {raw[0]} @{e.offset:x}",
                                        f"block {b} = {mod}.OBJ (no ASM); PUBDEF offset equals "
                                        f"the entry offset"))
                else:
                    unnamed.append((e.index, f"{mod}.OBJ: {len(names)} PUBDEFs at {e.offset:#x}"))
            continue
        text = asm.read_bytes().decode("latin-1")
        labels = asm_code_labels(text)
        ext_upper = {n.upper() for n in externals}
        cands = sorted((labels[p.upper()] for p in asm_publics(text)
                        if p.upper() not in ext_upper and p.upper() in labels),
                       key=lambda x: x[1])
        cands = list(dict.fromkeys(cands))
        fresh = [o for o in offs if all(x.index not in known for x in groups[o])]
        reason = None
        if len(fresh) != len(cands):
            reason = (f"{mod}.ASM: {len(fresh)} unnamed entry offsets but {len(cands)} candidate "
                      f"PUBLIC labels")
        else:
            assign = dict(zip(fresh, cands))
            lines = []
            for o in offs:
                if o in assign:
                    lines.append(assign[o][1])
                else:
                    ks = [labels.get(known[x.index].upper()) for x in groups[o] if x.index in known]
                    if None in ks:
                        reason = f"{mod}.ASM: an external of block {b} has no code label"
                        break
                    lines.append(min(k[1] for k in ks))
            if reason is None and any(a >= c for a, c in zip(lines, lines[1:])):
                reason = f"{mod}.ASM: label order contradicts the entry offsets"
        if reason:
            unnamed += [(e.index, reason) for e in todo]
            continue
        seq = ", ".join(
            f"{o:#x}=" + "/".join(known.get(x.index, assign.get(o, ("?",))[0])
                                  for x in groups[o]) for o in offs)
        rule = (f"block {b} = {mod} (link position {b + 1}); offset order {seq} matches the "
                f"label order in {asm.name}")
        for o in fresh:
            name, line = assign[o]
            for e in groups[o]:
                out.append(Proposal(e.index, name, mod, b, o, f"{asm.name}:{line}", rule))
        for e in todo:
            if e.offset not in assign:
                unnamed.append((e.index, f"aliases an external in {mod}"))
    return sorted(out, key=lambda p: p.index), sorted(unnamed)


@dataclass(frozen=True)
class RtlRow:
    version: str
    index: int
    name: str
    evidence: str
    reviewer: str


def read_rows(path) -> list[RtlRow]:
    """data/inputs/hand-names-7x.csv. Raises on a bad header, version, index, empty name or
    evidence, unknown reviewer, or a (version, index) listed twice."""
    with open(path, newline="") as f:
        r = csv.reader(f)
        if next(r, None) != HEADER:
            raise ValueError(f"{path}: header is not {','.join(HEADER)}")
        out, seen = [], set()
        for n, row in enumerate(r, 2):
            if len(row) != 5 or row[0] not in VERSIONS or not row[1].strip().isdigit() \
                    or not row[2].strip() or not row[3].strip():
                raise ValueError(f"{path}:{n}: expected version (70|701),index,name,evidence,reviewer")
            if row[4].strip() not in REVIEWERS:
                raise ValueError(f"{path}:{n}: reviewer {row[4]!r} is not one of {', '.join(REVIEWERS)}")
            key = (row[0], int(row[1]))
            if key in seen:
                raise ValueError(f"{path}:{n}: version {key[0]} index {key[1]} listed twice")
            seen.add(key)
            out.append(RtlRow(row[0], key[1], row[2].strip(), row[3].strip(), row[4].strip()))
        return out


def reviewed(rows: list[RtlRow], version: str) -> dict[int, str]:
    """{index: name} for that version's rows a reviewer has passed (reviewer == REVIEWED)."""
    return {r.index: r.name for r in rows if r.version == version and r.reviewer == REVIEWED}


def rtl_rows(named: dict[int, str], entry_addrs: dict[int, str], taken: set[str],
             dropped: list[tuple[int, str, str]] | None = None,
             indices: set[int] | None = None,
             skipped: list[tuple[int, str]] | None = None) -> list:
    """Name rows (source `rtl`, unit System) for the reviewed entries `named` {index: name},
    at their EXE address. An entry whose address already has a System name (`taken`, e.g.
    an alias of an external) or an earlier rtl row gets none (lowest index wins; appended to
    `dropped` as (index, name, "address taken")). An entry not placed in this EXE (its block
    is not linked) gets no row and is appended to `skipped` as (index, name), so the caller
    can report it. Raises on an index that is not a TPU entry (`indices`)."""
    from .names import NameRow
    rows, seen = [], set(taken)
    for k in sorted(named):
        if indices is not None and k not in indices:
            raise ValueError(f"rtl name {named[k]!r}: the System TPU has no entry {k}")
        if k not in entry_addrs:
            if skipped is not None:
                skipped.append((k, named[k]))
            continue
        a = entry_addrs[k]
        if a in seen:
            if dropped is not None:
                dropped.append((k, named[k], "address taken"))
            continue
        seen.add(a)
        rows.append(NameRow(a, named[k], "System", SOURCE))
    return rows
