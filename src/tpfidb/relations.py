"""Derived-name relations: an RTL routine that is never CALLed, named through the routine that
installs it (derived names).

Two installation mechanisms, both read from the RTL source, never written by hand:

- `setvec`: the installer hands the target to DOS as an interrupt handler (DX = OFFSET target,
  AX = 25h*256 + vector, INT 21h; rtlsrc.setvec_operands). In a binary, tpnames.setvec_targets.
- `store`: the installer writes the target's offset, with its own segment, into a far pointer
  (HeapError, a text-file record's procedure slot). In a binary the target is the `ordinal`-th
  of the `count` distinct targets tpnames.ordered_stored_targets finds in the installer's span,
  ordered by first store. The source side computes the same order (`_source_stores`).

The installer is the routine whose label is the nearest non-local label before the operand's
source line; it and the target must both be reviewed names of the slug (`reviewed_names`), and
the target must have an entry in MECHANISM, whose text a consumer shows with the derived name.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass
from pathlib import Path

from . import rtlnames, rtlsrc, srcnames, syspas, tpmap, tpnames, tpu
from .names import NameRow, read_names
from .tiers import REVIEWED

MECHANISM = {
    "Int00Handler": "divide-error interrupt 00h handler",
    "Int24Handler": "DOS critical-error interrupt 24h handler",
    "Int3FHandler": "overlay manager interrupt 3Fh handler",
    "CtrlBreak": "Ctrl-Break interrupt 1Bh handler",
    "HeapFailure": "default HeapError function",
    "FileClose": "text-file close procedure",
    "CrtReturn": "Crt text-file flush/close procedure",
}
SEVEN_X = ("70", "701")


@dataclass(frozen=True)
class Relation:
    slug: str
    installer: str          # Unit.Name
    kind: str               # "setvec" | "store"
    vector: int | None      # setvec
    ordinal: int | None     # store: 1-based, among `count` distinct targets by first store
    count: int | None
    target: str             # Unit.Name
    where: str              # FILE.ASM:line of the target's operand
    mechanism: str


def reviewed_names(slug: str, root: Path) -> list[dict]:
    """[{"unit", "name"}] of every reviewed name tpnames applies for `slug` (the sources
    scripts/build passes tpnames): the reviewed rows of data/inputs/rtl-names-SLUG.csv; for
    7.x also SYSTEM.PAS's MSDOS externals (the BP7 RTL source's SYSTEM.PAS, --syspas) and the reviewed
    data/inputs/hand-names-7x.csv rows of the version (--rtl-names); for 4.0-6.0 the System rows of
    data/reports/names-SLUG.csv (--tiers); and, where data/inputs/fid-twins-SLUG.csv exists (4.0),
    its reviewed rows (--twins, source fidtwin)."""
    out = [{"unit": s.unit, "name": s.name}
           for s in srcnames.reviewed(srcnames.read_rows(root / "data" / "inputs" / f"rtl-names-{slug}.csv"))]
    if slug in SEVEN_X:
        sysp = root / "local" / "round1" / "rtl00" / "SYSTEM.PAS"
        out += [{"unit": "System", "name": e.name}
                for e in syspas.parse_externals(sysp.read_bytes().decode("latin-1"), {"MSDOS"})]
        hand = rtlnames.reviewed(rtlnames.read_rows(root / "data" / "inputs" / "hand-names-7x.csv"), slug)
        out += [{"unit": "System", "name": n} for n in hand.values()]
    else:
        out += [{"unit": r.unit, "name": r.name}
                for r in read_names(root / "data" / "reports" / f"names-{slug}.csv") if r.unit == "System"]
    twins = root / "data" / "inputs" / f"fid-twins-{slug}.csv"
    if twins.exists():
        out += [{"unit": s.unit, "name": s.name}
                for s in srcnames.reviewed(srcnames.read_twin_rows(twins))]
    return out


def _unit_of(module: str) -> str:
    return "Crt" if module.upper() == "CRT" else "System"


def from_source(slug: str, rtl_rows: list[dict], rtl: Path,
                mechanism: dict[str, str] | None = None,
                skipped: list[str] | None = None) -> list[Relation]:
    """The relations the RTL source `rtl` states between reviewed names (`rtl_rows`: dicts
    with `unit` and `name`, and `reviewer` where the source has one, which must then be
    controller+review). Only the real-mode modules SYSTEM.PAS links ({$L}, MSDOS) and CRT are
    read. A store target that shares its first store with another target (their binary order
    is the link order, which the source cannot give) yields no relation. `mechanism`
    replaces the MECHANISM table (tests).

    The store model (`_source_stores`) knows one store form: `MOV x.ofs,v` directly followed by
    `MOV x.seg,s`. The binary rule also counts STOSW pairs and `[m]`/`[m+2]` word pairs; a
    reviewed routine whose body holds either form, and which takes the OFFSET of a label with
    a mechanism entry, gets no store relation, and `<installer>: unmodelled store form <what>`
    is appended to `skipped`, so the source and binary counts never diverge silently."""
    mech = MECHANISM if mechanism is None else mechanism
    known: dict[tuple[str, str], str] = {}
    for r in rtl_rows:
        if r.get("reviewer", REVIEWED) == REVIEWED:
            known[(r["unit"], r["name"].upper())] = r["name"]
    linked = rtlnames.link_modules((rtl / "SYSTEM.PAS").read_bytes().decode("latin-1"),
                                   {"MSDOS"}) + ["CRT"]
    mods = {}
    for mod in linked:
        p = rtl / f"{mod}.ASM"
        if p.exists():
            mods[mod] = rtlsrc.parse_asm(p.read_bytes().decode("latin-1"), mod)
    out: list[Relation] = []

    def name(unit: str, label: str) -> str | None:
        return known.get((unit, label.upper()))

    # set-vector relations
    for label, ops in sorted(rtlsrc.setvec_operands(rtl).items()):
        for vec, where in ops:
            file, line = where.split(":")
            mod = file.rsplit(".", 1)[0]
            if mod not in mods:
                continue
            unit = _unit_of(mod)
            inst = _routine_at(mods[mod], int(line))
            if inst is None:
                continue
            i_name, t_name = name(unit, inst), name(unit, label)
            if i_name is None or t_name is None or t_name not in mech:
                continue
            out.append(Relation(slug, f"{unit}.{i_name}", "setvec", vec, None, None,
                                f"{unit}.{t_name}", where, mech[t_name]))
    # store relations
    for mod, m in mods.items():
        unit = _unit_of(mod)
        for lab in m.labels:
            if lab.kind not in ("public", "internal"):
                continue
            i_name = name(unit, lab.name)
            if i_name is None:
                continue
            body = _routine_body(m, lab.name)
            odd = _unmodelled_store(body)
            if odd is not None:
                takes = {x.upper() for ins in body for x in rtlsrc._OFFSET_OF.findall(ins.operands)}
                if any(t.upper() in takes for t in mech):
                    if skipped is not None:
                        skipped.append(f"{unit}.{i_name}: unmodelled store form {odd}")
                    continue
            first, lines = _source_stores(body)
            groups: dict[int, list[str]] = {}
            for t, k in first.items():
                groups.setdefault(k, []).append(t)
            for t, k in first.items():
                t_name = name(unit, t)
                if t_name is None or t_name not in mech or len(groups[k]) != 1:
                    continue
                ordinal = 1 + sum(1 for k2 in first.values() if k2 < k)
                out.append(Relation(slug, f"{unit}.{i_name}", "store", None, ordinal, len(first),
                                    f"{unit}.{t_name}", f"{mod}.ASM:{lines[t]}",
                                    mech[t_name]))
    return sorted(out, key=lambda r: (r.installer, r.kind, r.where))


def _unmodelled_store(body: list[rtlsrc.SrcInstr]) -> str | None:
    """A store form of the binary rule the source walk does not model (`STOSW at line N`,
    `word pair at line N`: `MOV m,..` then `MOV m+2,..`), else None."""
    dests: list[tuple[int, str]] = []
    for ins in body:
        mn = ins.mnemonic.upper()
        if mn == "STOSW":
            return f"STOSW at line {ins.line}"
        ops = [o.strip() for o in ins.operands.split(",")] if ins.operands else []
        if mn == "MOV" and len(ops) == 2:
            d = ops[0].replace(" ", "").upper()
            if d not in tpnames._REG_OF and d not in ("CS", "DS", "ES", "SS"):
                for line, prev in dests:
                    if d in (prev + "+2", prev[:-1] + "+2]" if prev.endswith("]") else None):
                        return f"word pair at line {line}"
                dests.append((ins.line, d))
    return None


def _routine_at(m: rtlsrc.AsmModule, line: int) -> str | None:
    """The nearest non-local label at or before `line`, when it is a code label."""
    best = None
    for lab in m.labels:
        if lab.kind == "local" or lab.line > line:
            continue
        if best is None or lab.line > best.line:
            best = lab
    if best is None or best.kind not in ("public", "internal"):
        return None
    return best.name


def _routine_body(m: rtlsrc.AsmModule, label: str) -> list[rtlsrc.SrcInstr]:
    """The instructions from `label` to the next non-local label."""
    out: list[rtlsrc.SrcInstr] = []
    inside = False
    for ins in m.instrs:
        nonlocal_labels = [x for x in ins.labels if not x.startswith("@@")]
        if inside and nonlocal_labels:
            break
        if label in ins.labels:
            inside = True
        if inside:
            out.append(ins)
    return out


_SEG = ("SEG",)


def _source_value(src: str, st: dict) -> frozenset | None:
    s = src.strip()
    u = s.upper()
    m = rtlsrc._OFFSET_OF.fullmatch(s)
    if m is not None and not m[1].startswith("@@"):
        return frozenset({("L", m[1].upper())})
    if u == "CS" or u.startswith("SEG "):
        return frozenset({_SEG})
    if u in tpnames._REG16:
        return st.get(u)
    return None


def _is_reg(op: str) -> bool:
    return op.upper() in tpnames._REG_OF or op.upper() in ("CS", "DS", "ES", "SS")


def _source_stores(body: list[rtlsrc.SrcInstr]) -> tuple[dict[str, int], dict[str, int]]:
    """({UPPER target label: index of its first far-pointer store}, {label: line of its first
    OFFSET operand in the body}) for one routine's source, with the binary rule's semantics
    (tpnames._span_flow without segment tracking): registers carry OFFSET labels and
    CS/SEG values; a store pair is `MOV x.ofs,v` directly followed by `MOV x.seg,s` where s is
    only segment values and v only labels. Instructions the binary rule does not model forget
    every register; local labels merge the fall-through and forward-jump states (registers
    known on every path, values united); a backward jump adds nothing."""
    st: dict = {}
    flows = True
    pending: dict[str, list[dict]] = {}
    stores: list[tuple[int, str, frozenset | None]] = []   # (index, destination, value)
    lines: dict[str, int] = {}
    for k, ins in enumerate(body):
        locs = [x.upper() for x in ins.labels if x.startswith("@@")]
        if locs:
            inc = ([st] if flows else []) + [s for x in locs for s in pending.pop(x, [])]
            st = _merge(inc)
            flows = True
        elif not flows:
            st, flows = {}, True
        for lab in rtlsrc._OFFSET_OF.findall(ins.operands):
            if not lab.startswith("@@"):
                lines.setdefault(lab.upper(), ins.line)
        mn = ins.mnemonic.upper()
        ops = [o.strip() for o in ins.operands.split(",")] if ins.operands else []
        dst = ops[0].upper() if ops else ""
        if mn == "MOV" and len(ops) == 2:
            val = _source_value(ops[1], st)
            if dst in tpnames._REG16:
                st.pop(dst, None)
                if val is not None:
                    st[dst] = val
            elif dst in tpnames._REG_OF:
                st.pop(tpnames._REG_OF[dst], None)
            elif dst not in ("CS", "DS", "ES", "SS"):
                stores.append((k, ops[0].replace(" ", "").upper(), val))
        elif mn in tpnames._KNOWN_WRITES:
            if dst in tpnames._REG_OF:
                st.pop(tpnames._REG_OF[dst], None)
        elif mn in tpnames._NO_WRITES:
            pass
        elif mn.startswith("J"):
            tgt = ops[0].upper() if ops else ""
            if tgt.startswith("@@"):
                pending.setdefault(tgt, []).append(dict(st))
            if mn == "JMP":
                flows = False
        elif mn in ("RET", "RETF", "IRET"):
            flows = False
        else:
            st = {}
    first: dict[str, int] = {}
    by_index = {k: (d, v) for k, d, v in stores}
    for k, d, v in stores:
        if not d.endswith(".OFS") or k + 1 not in by_index:
            continue
        d2, v2 = by_index[k + 1]
        if d2 != d[:-4] + ".SEG" or v2 != frozenset({_SEG}) or not v:
            continue
        if any(x[0] != "L" for x in v):
            continue
        for _, lab in v:
            first.setdefault(lab, k)
    return first, {t: lines[t] for t in first if t in lines}


def _merge(states: list[dict]) -> dict:
    if not states:
        return {}
    keys = set(states[0])
    for s in states[1:]:
        keys &= set(s)
    out = {}
    for r in keys:
        v: frozenset = frozenset()
        for s in states:
            v |= s[r]
        out[r] = v
    return out


# --- probe checks ------------------------------------------------------------------------------

def _exe_parts(exe: Path):
    raw = exe.read_bytes()
    if raw[:2] not in (b"MZ", b"ZM"):
        raise ValueError(f"{exe}: not an MZ executable")
    image = raw[struct.unpack_from("<H", raw, 8)[0] * 16:]
    n, table = struct.unpack_from("<H", raw, 6)[0], struct.unpack_from("<H", raw, 0x18)[0]
    relocs = {s * 16 + o for o, s in (struct.unpack_from("<HH", raw, table + 4 * i)
                                      for i in range(n))}
    return image, relocs


def _segment(exe: Path, unit: str):
    """(linear start, length) of the unit's CODE segment in the EXE's map (beside it)."""
    mp = exe.with_suffix(".MAP")
    m = tpmap.parse_tpmap(mp.read_bytes().decode("ascii", errors="replace"),
                          tpmap_made=tpmap.made_by_tpmap(mp), path=mp)
    segs = [s for s in m.segments if s.cls == "CODE" and s.name.upper() == unit.upper()]
    if len(segs) != 1:
        return None
    s = segs[0]
    return s.start, (s.stop + 1 - s.start if s.length is None else s.length)


def find_target(rel: Relation, exe: Path, rows: list[NameRow], installer: str) \
        -> tuple[int | None, str]:
    """(the target's offset in the installer's segment, detail), or (None, why) where the
    relation does not pick exactly one target: the derived pass's own rule. `installer` is the
    installer's address (`seg:off`); its span runs to the next address `rows` holds in that
    segment (the decode starts are all of them). A setvec relation needs its vector set
    exactly once in the span, to one offset; a store relation exactly `count` distinct
    stored targets in the span (tpnames.ordered_stored_targets), and takes the `ordinal`-th."""
    unit, _ = rel.installer.split(".", 1)
    g, ioff = installer.split(":")[0], int(installer.split(":")[1], 16)
    seg = _segment(exe, unit)
    if seg is None:
        return None, f"no single {unit} CODE segment in the map"
    start, length = seg
    if tpnames.ghidra_segment(start) != g:
        return None, f"{unit} segment is {tpnames.ghidra_segment(start)}, the installer is in {g}"
    image, relocs = _exe_parts(exe)
    code = image[start:start + length]
    rr = {x - start for x in relocs if start <= x < start + length}
    starts = sorted({int(r.address.split(":")[1], 16) for r in rows
                     if r.address.split(":")[0] == g})
    end = min([x for x in starts if x > ioff] + [length])
    if rel.kind == "setvec":
        sites = [(at, v, t) for at, v, t in tpnames.setvec_sites(code, starts, start // 16, rr)
                 if ioff <= at < end and v == rel.vector]
        if len(sites) != 1:
            return None, f"vector {rel.vector:02x}h set {len(sites)} times in {installer}..{end:04x}"
        (t,) = sites[0][2]
        return t, f"vector {rel.vector:02x}h -> {t:04x}"
    got = tpnames.ordered_stored_targets(code, starts, start // 16, rr, (ioff, end))
    if len(got) != rel.count:
        return None, f"store count {len(got)}!={rel.count} in {installer}..{end:04x}"
    t = got[rel.ordinal - 1]
    return t, f"store {rel.ordinal}/{rel.count} -> {t:04x}"


def check_probe(rel: Relation, exe: Path, names_csv: Path) -> tuple[str, str]:
    """("ok"|"fail"|"absent"|"untruthed", detail) for one compiled probe. `names_csv` is the
    probe's truth (`truth_rows`: every name tpnames applies plus every reviewed RTL-source row
    placed without the function-start rule); the EXE's map must lie beside it.
    `absent`: the truth does not hold the installer (not linked). `untruthed`: it holds the
    installer but not the target (counted apart; it does not block shipping). `ok` when
    `find_target` picks exactly the target's truth offset; `fail` otherwise."""
    rows = read_names(names_csv, truth=True)   # written from truth_rows, which keeps aliases
    by_name = {f"{r.unit}.{r.name}".upper(): r.address for r in rows}
    ia, ta = by_name.get(rel.installer.upper()), by_name.get(rel.target.upper())
    if ia is None:
        return "absent", "installer not linked"
    if ta is None:
        return "untruthed", f"installer at {ia}, target has no truth address"
    if ta.split(":")[0] != ia.split(":")[0]:
        return "fail", f"target {ta} is not in the installer's segment"
    got, detail = find_target(rel, exe, rows, ia)
    if got is None:
        return "fail", detail
    if got != int(ta.split(":")[1], 16):
        return "fail", f"{detail}, truth {ta}"
    return "ok", detail


def score_heldout(rel: Relation, exe: Path, truth: list[NameRow]) -> tuple[str, str]:
    """("right"|"wrong"|"untruthed"|"skipped"|"absent", detail): the relation applied in one
    held-out program at the TRUTH installer address, the derived address scored against TRUTH
    (`truth`: `truth_rows` of the program's TRUTH.csv, so the target's truth does not rest on
    the detection the relation uses).
    `skipped`: the relation picks no single target (the derived pass names nothing);
    `untruthed`: TRUTH has neither the target's name nor any name at the derived address;
    `wrong`: the name is elsewhere in TRUTH, or another name is at the derived address."""
    by_name = {f"{r.unit}.{r.name}".upper(): r.address for r in truth}
    ia = by_name.get(rel.installer.upper())
    if ia is None:
        return "absent", "installer not in TRUTH"
    got, detail = find_target(rel, exe, truth, ia)
    if got is None:
        return "skipped", detail
    addr = f"{ia.split(':')[0]}:{got:04x}"
    ta = by_name.get(rel.target.upper())
    there = [f"{r.unit}.{r.name}" for r in truth if r.address == addr]
    if ta is None:
        if there:
            return "wrong", f"{detail}: TRUTH names {addr} {there[0]}"
        return "untruthed", f"{detail}: {addr}, no TRUTH name"
    if ta != addr:
        return "wrong", f"{detail}: {addr}, TRUTH has the target at {ta}"
    return "right", f"{detail}: {addr}"


# --- data/reports/relations-<slug>.csv ---------------------------------------------------------

CSV_HEADER = ["installer", "kind", "vector", "ordinal", "count", "target", "where", "mechanism",
              "probes_ok", "probes_fail", "probes_absent", "probes_untruthed", "ships"]


def _cell(v: int | None, hexa: bool = False) -> str:
    if v is None:
        return ""
    return f"0x{v:02x}" if hexa else str(v)


def relation_row(rel: Relation, tally: dict[str, int]) -> list[str]:
    """One CSV row; `ships` = yes only with no failing probe and at least one ok."""
    ships = "yes" if tally.get("fail", 0) == 0 and tally.get("ok", 0) >= 1 else "no"
    return [rel.installer, rel.kind, _cell(rel.vector, True), _cell(rel.ordinal),
            _cell(rel.count), rel.target, rel.where, rel.mechanism,
            *(str(tally.get(k, 0)) for k in ("ok", "fail", "absent", "untruthed")), ships]


def sidecar_relations(path: Path, slug: str) -> list[dict]:
    """The `relations` key of a sidecar: the ships=yes rows of data/reports/relations-<slug>.csv,
    ints or null. Raises ValueError on another slug's file name, a bad header or cell."""
    if path.name != f"relations-{slug}.csv":
        raise ValueError(f"{path}: a slug {slug} relations file is named relations-{slug}.csv")
    import csv
    with open(path, newline="") as f:
        r = csv.reader(f)
        if next(r, None) != CSV_HEADER:
            raise ValueError(f"{path}: header is not {','.join(CSV_HEADER)}")
        out = []
        for n, row in enumerate(r, 2):
            if len(row) != len(CSV_HEADER):
                raise ValueError(f"{path}:{n}: expected {len(CSV_HEADER)} fields")
            d = dict(zip(CSV_HEADER, row))
            if d["kind"] not in ("setvec", "store") or d["ships"] not in ("yes", "no"):
                raise ValueError(f"{path}:{n}: bad kind or ships")
            want = ("vector",) if d["kind"] == "setvec" else ("ordinal", "count")
            if any(not d[k] for k in want) or not all(d[k] for k in
                                                      ("installer", "target", "where", "mechanism")):
                raise ValueError(f"{path}:{n}: incomplete row")
            if d["ships"] != "yes":
                continue
            out.append({"installer": d["installer"], "kind": d["kind"],
                        "vector": int(d["vector"], 0) if d["vector"] else None,
                        "ordinal": int(d["ordinal"]) if d["ordinal"] else None,
                        "count": int(d["count"]) if d["count"] else None,
                        "target": d["target"], "where": d["where"],
                        "mechanism": d["mechanism"]})
        return out


def truth_rows(exe: Path, tpl: Path, names_csv: Path, rtl_csv: Path) -> list[NameRow]:
    """A program's PLACEMENT-ONLY truth, for `check_probe` (a probe's NAMES.csv) and
    `score_heldout` (a held-out TRUTH.csv): the rows of `names_csv` other than its `rtlsrc`
    rows, plus every reviewed row of `rtl_csv` (data/inputs/rtl-names-SLUG.csv) placed as
    tpnames.rtlsrc_rows places it, but with the function-start rule off (every placed row is
    named). The `rtlsrc` rows of `names_csv` are dropped because tpnames names them only where
    a function start is found, and the stored-offset and set-vector rules are the same byte
    detection the relations use: a truth gated on that detection would turn a wrong derived
    name into `untruthed`. Placement (TPU block / Crt segment offset) does not read the code.
    With no reviewed row in `rtl_csv` the rest is returned without reading `tpl`. The EXE's
    map lies beside it."""
    # a held-out TRUTH.csv may hold `tpmap-alias` rows (4.0, heldout.tpmap_truth)
    taken = [r for r in read_names(names_csv, truth=True) if r.source != tpnames.RTLSRC]
    reviewed = srcnames.reviewed(srcnames.read_rows(rtl_csv))
    if not reviewed:
        return taken
    image, _ = _exe_parts(exe)
    mp = exe.with_suffix(".MAP")
    m = tpmap.parse_tpmap(mp.read_bytes().decode("ascii", errors="replace"),
                          tpmap_made=tpmap.made_by_tpmap(mp), path=mp)
    sysseg = [s for s in m.segments if s.cls == "CODE" and s.name.upper() == "SYSTEM"]
    if len(sysseg) != 1:
        raise ValueError(f"{exe}: expected one System CODE segment")
    s = sysseg[0]
    unit = tpu.read_system_unit(tpl.read_bytes())
    placement = tpnames.place_blocks(unit, image[s.start:s.stop + 1])
    seg_g = tpnames.ghidra_segment(s.start)
    crts = [c for c in m.segments if c.cls == "CODE" and c.name.upper() == "CRT"]
    crt = None
    if crts:
        c = crts[0]
        crt = (tpnames.ghidra_segment(c.start), c.stop + 1 - c.start if c.length is None else c.length)
    crt_unit = next((r.unit for r in taken if r.unit.upper() == "CRT"), "Crt")
    skipped: list[str] = []
    rows = tpnames.rtlsrc_rows(reviewed, unit, placement,
                               seg_g, crt, crt_unit, taken, skipped,
                               call_targets=lambda addrs: set(addrs))
    return taken + rows
