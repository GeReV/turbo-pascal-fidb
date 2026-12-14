"""srcnames: candidate name rows from the placed labels of Borland's RTL source.

Why it exists: `rtlalign` places the RTL source's labels in each version's compiled
Crt segment and System blocks. Those placements become `pending` rows of
data/inputs/rtl-names-<slug>.csv, which an independent reviewer confirms (reviewer `controller+review`)
before `tpnames --rtlsrc` applies them (source `rtlsrc`). This module holds the rule that turns
placements into candidates, and the CSV schema both sides share.

Row CSV (HEADER): unit (System | Crt), unit_len (hex: the TPU's total System code size, or the
PROBEUNI Crt segment length; `tpnames --rtlsrc` applies a Crt row only to a Crt segment of
that length), address (`0000:xxxx`: the full-link address for System, the Crt segment offset
for Crt), name (the label's source spelling), kind (internal | public | entry:<k> | pas),
where (FILE.ASM:line, or CRT.PAS:line for a `pas` row), evidence, reviewer (tiers.REVIEWERS).

The candidate RULE (`candidates`):
  - proposed statuses are clean, start and entry; an anchor (label == prev_anchor: already
    named) and the statuses anchor, data, unplaced, boundary, local and quarantined are not;
  - an address that already has a name (`existing`) is not proposed (`address named <n>`),
    nor a name the version already has at another address (`name already at <a>`);
  - several labels on one address (aliases): the one in `known_names` (every version's
    existing names) wins, else the first `public` in source order, else the first label; the
    others are `alias of <winner>`;
  - a `start` or `entry` row is proposed only when equal/total >= 0.5 and its unmatched code
    before the last matched source instruction (`unmatched_code`) is at most `total`, else
    `weak start (<equal>/<total>, <n> extra)`;
  - a label spelled the same in two modules is proposed in neither (`name in modules A, B`):
    one (unit, name) names one routine. With `qualify_twins` (opt-in; the one case where a
    suffix is not counted as an invented name) every copy is instead named `<MODULE>_<label>` (`qualified_name`:
    the module's source file stem as the aligner reports it, `_`, the label's source
    spelling). A two-module label (`twin_modules`) is a code label (kind not `data`) placed
    in two or more distinct modules of one unit, whether or not each copy is proposed. Each
    copy still passes the rules above on its own (a weak or anchored copy stays unproposed,
    the other is still named), and the qualified name must not already be the version's
    name elsewhere (`name <q> already at <a>`) nor another placed label's spelling (`name
    <q> is a label at <a>`). `twin_labels` lists every copy with its outcome (the scope
    report, twin-labels.csv, not shipped).
Evidence (one cell, `; `-separated): the status (`start-only` for start, `entry <k>` with
`, start-only` when the entry's body differs), the matched instruction count, the anchors,
`block <b> = <MODULE>` and `containing entry <k> <name|unnamed>` (System; the latter for
internal labels), `call target <off>`, the aligner's per-routine differences (`compact_evidence`:
mnemonic runs longer than MAX_RUN are counted, not listed) and `name differs from <version>'s
<name> for this label` when another version's existing name sits on this label. The dump path
is appended by the caller.
"""
import csv
import re
from dataclasses import dataclass
from pathlib import Path

from .tiers import REVIEWED, REVIEWERS

HEADER = ["unit", "unit_len", "address", "name", "kind", "where", "evidence", "reviewer"]
UNITS = ("System", "Crt")
PROPOSED = ("clean", "start", "entry")
MAX_RUN = 6  # longest mnemonic run kept in evidence; longer runs become "<n> instructions"
_ADDR = re.compile(r"^0000:[0-9a-f]{4}$")
_HEX = re.compile(r"^[0-9a-f]+$")
_KIND = re.compile(r"^(internal|public|pas|entry:[1-9][0-9]*)$")
_WHERE = re.compile(r"^[A-Z0-9_]+\.(ASM|PAS):[1-9][0-9]*$")
_MNEMONIC = re.compile(r"^[A-Z][A-Z0-9]+$")


@dataclass(frozen=True)
class SrcRow:
    unit: str
    unit_len: str
    address: str
    name: str
    kind: str
    where: str
    evidence: str
    reviewer: str


def read_rows(path) -> list[SrcRow]:
    """data/inputs/rtl-names-<slug>.csv. Raises ValueError on a bad header, unit, unit_len,
    address, kind, where or reviewer, an empty name or evidence, or a (unit, address) or
    (unit, name) listed twice."""
    with open(path, newline="") as f:
        r = csv.reader(f)
        if next(r, None) != HEADER:
            raise ValueError(f"{path}: header is not {','.join(HEADER)}")
        out: list[SrcRow] = []
        seen: set[tuple[str, str]] = set()
        for n, row in enumerate(r, 2):
            if len(row) != len(HEADER):
                raise ValueError(f"{path}:{n}: expected {len(HEADER)} fields, got {len(row)}")
            s = SrcRow(*row)
            bad = []
            if s.unit not in UNITS:
                bad.append(f"unit {s.unit!r}")
            if not _HEX.match(s.unit_len):
                bad.append(f"unit_len {s.unit_len!r}")
            if not _ADDR.match(s.address):
                bad.append(f"address {s.address!r}")
            if not _KIND.match(s.kind):
                bad.append(f"kind {s.kind!r}")
            if not _WHERE.match(s.where):
                bad.append(f"where {s.where!r}")
            if s.reviewer not in REVIEWERS:
                bad.append(f"reviewer {s.reviewer!r}")
            if not s.name.strip():
                bad.append("empty name")
            if not s.evidence.strip():
                bad.append("empty evidence")
            if bad:
                raise ValueError(f"{path}:{n}: " + ", ".join(bad))
            for key in ((s.unit, s.address), (s.unit, s.name)):
                if key in seen:
                    raise ValueError(f"{path}:{n}: {key[0]} {key[1]} listed twice")
                seen.add(key)
            out.append(s)
        return out


TWIN_HEADER = ["unit", "unit_len", "address", "name", "kind", "full_hash", "evidence",
               "reviewer"]
_TWIN_KIND = re.compile(r"^(internal|entry:[1-9][0-9]*)$")
_HASH = re.compile(r"^[0-9a-f]{16}$")


def read_twin_rows(path) -> list[SrcRow]:
    """data/inputs/fid-twins-<slug>.csv (TWIN_HEADER): System routines named by FID full-hash
    identity with a reviewed name of another version (`tpnames --twins`). Each row becomes a
    SrcRow whose `where` is `FIDHASH:<full_hash>`, so tpnames places it exactly like an rtlsrc
    row (same unit_len check, block placement and function-start rule). Raises ValueError on
    a bad header, a unit other than System, a bad unit_len, address, kind (internal or
    entry:N), full_hash (16 lower-case hex digits) or reviewer, an empty name or evidence, or
    an address or name listed twice."""
    with open(path, newline="") as f:
        r = csv.reader(f)
        if next(r, None) != TWIN_HEADER:
            raise ValueError(f"{path}: header is not {','.join(TWIN_HEADER)}")
        out: list[SrcRow] = []
        seen: set[str] = set()
        for n, row in enumerate(r, 2):
            if len(row) != len(TWIN_HEADER):
                raise ValueError(f"{path}:{n}: expected {len(TWIN_HEADER)} fields, "
                                 f"got {len(row)}")
            unit, unit_len, address, name, kind, full_hash, evidence, reviewer = row
            bad = []
            if unit != "System":
                bad.append(f"unit {unit!r} (System only)")
            if not _HEX.match(unit_len):
                bad.append(f"unit_len {unit_len!r}")
            if not _ADDR.match(address):
                bad.append(f"address {address!r}")
            if not _TWIN_KIND.match(kind):
                bad.append(f"kind {kind!r}")
            if not _HASH.match(full_hash):
                bad.append(f"full_hash {full_hash!r}")
            if reviewer not in REVIEWERS:
                bad.append(f"reviewer {reviewer!r}")
            if not name.strip():
                bad.append("empty name")
            if not evidence.strip():
                bad.append("empty evidence")
            if bad:
                raise ValueError(f"{path}:{n}: " + ", ".join(bad))
            for key in (address, name):
                if key in seen:
                    raise ValueError(f"{path}:{n}: {key} listed twice")
                seen.add(key)
            out.append(SrcRow(unit, unit_len, address, name, kind, f"FIDHASH:{full_hash}",
                              evidence, reviewer))
        return out


def write_rows(rows: list[SrcRow], path) -> None:
    with open(path, "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(HEADER)
        for s in rows:
            w.writerow([s.unit, s.unit_len, s.address, s.name, s.kind, s.where, s.evidence,
                        s.reviewer])


def reviewed(rows: list[SrcRow]) -> list[SrcRow]:
    """The rows a reviewer confirmed (reviewer == controller+review); `pending` names nothing."""
    return [s for s in rows if s.reviewer == REVIEWED]


@dataclass(frozen=True)
class AlignRow:
    """One alignment CSV row, with what the CSV does not carry: the unit's length, the block's
    module (Crt: CRT) and, for System, the containing entry (`<k> <name|unnamed>`)."""
    unit: str
    unit_len: int
    block: int | None
    module: str
    label: str
    kind: str
    line: int
    offset: int | None
    address: str          # 0000:xxxx (full-link / Crt offset), "" when not placed
    status: str
    equal: int
    total: int
    prev_anchor: str
    next_anchor: str
    call_target: str = ""
    evidence: str = ""
    quarantine: str = ""
    containing: str = ""
    extra: int = 0        # unmatched code before the last matched source instruction
    into: str = ""        # an inserted module's row: the module of the block it sits in


def read_align(path, modules: dict[int, str], unit_len: int,
               containing: dict[tuple[int, int], str] | None = None) -> list[AlignRow]:
    """An alignment CSV (Crt or System) as AlignRows. `modules`: System block -> module, unless
    the row has its own `module` column (an inserted module's CSV, rtlalign.insert_csv);
    `containing`: (block, offset) -> `<k> <name|unnamed>` for System rows."""
    out = []
    with open(path, newline="") as f:
        for d in csv.DictReader(f):
            unit = d["unit"]
            block = int(d["block"]) if d["block"] else None
            off = int(d["offset"], 16) if d["offset"] else None
            into = ""
            if unit == "System" and d.get("module"):
                module = d["module"]      # a module inserted in another's block (rtlalign)
                into = modules.get(block, "?")
            elif unit == "System":
                if block not in modules:
                    raise ValueError(f"{path}: {d['label']}: block {block} has no module")
                module = modules[block]
            elif unit == "Crt":
                module = "CRT"
            else:
                raise ValueError(f"{path}: unit {unit!r}")
            cont = ""
            if containing is not None and block is not None and off is not None:
                cont = containing.get((block, off), "")
            out.append(AlignRow(unit, unit_len, block, module, d["label"], d["kind"],
                                int(d["line"]), off, d["full_link"], d["status"],
                                int(d["equal"]), int(d["total"]), d["prev_anchor"],
                                d["next_anchor"], d["call_target"], d["evidence"],
                                d.get("quarantine", ""), cont, into=into))
    return out


def compact_evidence(text: str) -> list[str]:
    """The aligner's per-routine evidence as `; ` parts, each run of more than MAX_RUN
    mnemonics replaced by its count (a long run is a transcript, not a note)."""
    parts = []
    for part in (p for p in text.split("; ") if p):
        toks = part.split(" ")
        out: list[str] = []
        run: list[str] = []
        for t in toks + [""]:
            if t and _MNEMONIC.match(t):
                run.append(t)
                continue
            if len(run) > MAX_RUN:
                out.append(f"{len(run)} instructions")
            else:
                out += run
            run = []
            if t:
                out.append(t)
        parts.append(" ".join(out))
    return parts


def _status_part(p: AlignRow) -> str:
    start_only = p.status == "start" or p.equal < p.total or bool(p.evidence)
    if p.status == "entry":
        k = p.kind.split(":", 1)[1] if p.kind.startswith("entry:") else "?"
        return f"entry {k}" + (", start-only" if start_only else "")
    return "start-only" if p.status == "start" else p.status


def evidence(p: AlignRow, other: list[tuple[str, str]] = ()) -> str:
    parts = [_status_part(p),
             f"{p.equal}/{p.total} source instructions matched from the label to the next label",
             f"anchors {p.prev_anchor or 'span start'} .. {p.next_anchor or 'span end'}"]
    if p.unit == "System":
        if p.into:
            parts.append(f"block {p.block} = {p.into}, {p.module} inserted (align-inserts)")
        else:
            parts.append(f"block {p.block} = {p.module}")
        if p.kind == "internal" and p.containing:
            parts.append(f"containing entry {p.containing}")
    if p.call_target:
        parts.append(f"call target {p.call_target}")
    parts += compact_evidence(p.evidence)
    parts += [f"name differs from {v}'s {n} for this label" for v, n in other]
    return "; ".join(parts)


_RANGE = re.compile(r"^:(\d+)(?:-(\d+))? ")
_AROUND = re.compile(r"^(after|before) :(\d+) extra (.*)$")


def unmatched_code(evidence: str, src_lines: list[int]) -> int:
    """Code-only instructions of a routine that come BEFORE its last matched source
    instruction (leading and interior), from the aligner's per-routine evidence
    (`rtlalign.routine_evidence`). `src_lines`: the lines of the routine's source
    instructions (label .. next label). Code that trails the last matched source instruction
    is not counted: it is a following unlabelled routine, not a difference in this one.
    Counted: `before :N extra X..` and `after :N extra X..` with a matched line after N, the
    code side of `:a-b S.. -> C..` before the last matched line, and the helper instructions
    of a `(split)` (all but the last)."""
    parts = [x for x in evidence.split("; ") if x]
    unmatched: set[int] = set()
    for x in parts:
        m = _RANGE.match(x)
        if m and not x.endswith("(split)"):
            a, b = int(m[1]), int(m[2] or m[1])
            unmatched |= {ln for ln in src_lines if a <= ln <= b}
    matched = [ln for ln in src_lines if ln not in unmatched]
    if not matched:
        return 0
    last = max(matched)
    n = 0
    for x in parts:
        m = _AROUND.match(x)
        if m:
            if m[1] == "before" or int(m[2]) < last:
                n += len(m[3].split())
            continue
        m = _RANGE.match(x)
        if m and " -> " in x:
            rhs = x.split(" -> ", 1)[1].split()
            if x.endswith("(split)"):
                if int(m[1]) <= last:
                    n += len(rhs) - 2           # the last mnemonic is the matched one
            elif int(m[2] or m[1]) < last:
                n += len(rhs)
    return n


def _not_proposed_reason(p: AlignRow) -> str | None:
    if p.label == p.prev_anchor:
        return "anchor"
    if p.status in ("start", "entry") and p.total and (
            p.equal * 2 < p.total or p.extra > p.total):
        return f"weak start ({p.equal}/{p.total}, {p.extra} extra)"
    if p.status in PROPOSED:
        return None
    if p.status == "quarantined":
        return f"quarantined ({p.quarantine.split('; ')[0]})"
    return p.status


def qualified_name(module: str, label: str) -> str:
    """The name of one copy of a two-module label: module stem, `_`, label."""
    return f"{module}_{label}"


def twin_modules(placements: list[AlignRow]) -> dict[tuple[str, str], list[str]]:
    """(unit, label) -> its sorted modules, for every code label (kind not `data`) placed in
    two or more distinct modules of the unit, whatever each copy's status."""
    mods: dict[tuple[str, str], set[str]] = {}
    for p in placements:
        if p.kind != "data":
            mods.setdefault((p.unit, p.label), set()).add(p.module)
    return {k: sorted(v) for k, v in mods.items() if len(v) > 1}


@dataclass(frozen=True)
class TwinCopy:
    """One copy of a two-module label and what `candidates(..., qualify_twins=True)` does
    with it: `proposed <qualified name>` or the reason it is not proposed."""
    unit: str
    label: str
    modules: str      # space-separated, sorted
    module: str
    kind: str
    line: int
    address: str
    status: str
    outcome: str


def twin_labels(placements: list[AlignRow], existing: dict[tuple[str, str], str],
                known_names: set[str]) -> list[TwinCopy]:
    """Every copy of every two-module label (`twin_modules`), in (unit, label, module)
    order, with its outcome under `qualify_twins` (the scope report)."""
    twins = twin_modules(placements)
    outcomes: dict[int, str] = {}
    candidates(placements, existing, known_names, qualify_twins=True, outcomes=outcomes)
    return [TwinCopy(p.unit, p.label, " ".join(twins[(p.unit, p.label)]), p.module, p.kind,
                     p.line, p.address, p.status, outcomes[id(p)])
            for p in sorted((p for p in placements
                             if (p.unit, p.label) in twins and p.kind != "data"),
                            key=lambda p: (UNITS.index(p.unit), p.label, p.module, p.line))]


def candidates(placements: list[AlignRow], existing: dict[tuple[str, str], str],
               known_names: set[str], *,
               other_names: dict[tuple[str, str, str], list[tuple[str, str]]] | None = None,
               qualify_twins: bool = False, outcomes: dict[int, str] | None = None,
               unmapped_copies: dict[tuple[str, str], list[str]] | None = None
               ) -> tuple[list[SrcRow], list[tuple[str, str]]]:
    """(pending rows, (label, reason) not proposed), by the module RULE. `existing`:
    (unit, address) -> the version's existing name; `known_names`: every version's existing
    names; `other_names`: (unit, MODULE, label) -> [(version, that version's name on it)];
    `qualify_twins`: name each copy of a two-module label `<MODULE>_<label>`
    instead of proposing neither; `outcomes`, when given, is filled with id(placement) ->
    `proposed <name>` or the reason that placement is not proposed.
    `unmapped_copies` (with `qualify_twins` only): (unit, label) -> the modules that the RTL's
    SYSTEM.PAS links and that also define the label, but that no block of this version maps
    (`unmapped_twin_copies`). Whether such a module is linked into the version is not
    established, so neither the plain nor a qualified name is proposed."""
    other_names = other_names or {}
    unmapped_copies = (unmapped_copies or {}) if qualify_twins else {}
    # twin_modules counts distinct modules, so a code label one module held twice would be
    # taken for a single copy: refuse that input rather than name it
    copies: set[tuple[str, str, str]] = set()
    for p in placements:
        if p.kind != "data":
            k = (p.unit, p.module, p.label)
            if k in copies:
                raise AssertionError(f"{p.unit}: label {p.label} placed twice in module {p.module}")
            copies.add(k)
    np: list[tuple[str, str]] = []
    seen: dict[int, str] = {}

    def no(p: AlignRow, why: str) -> None:
        np.append((p.label, why))
        seen[id(p)] = why

    twins = twin_modules(placements) if qualify_twins else {}
    label_at: dict[tuple[str, str], str] = {}
    for p in placements:
        if p.kind != "data" and p.address:
            label_at.setdefault((p.unit, p.label), p.address)
    groups: dict[tuple[str, str], list[AlignRow]] = {}
    for p in placements:
        why = _not_proposed_reason(p)
        if why is None and (p.offset is None or not p.address):
            why = "no address"
        if why is not None:
            no(p, why)
            continue
        groups.setdefault((p.unit, p.address), []).append(p)
    named_at = {(u, n): a for (u, a), n in existing.items()}
    winners: list[AlignRow] = []
    for key, ps in groups.items():
        if key in existing:
            for p in ps:
                no(p, f"address named {existing[key]}")
            continue
        ps = sorted(ps, key=lambda p: p.line)
        win = (next((p for p in ps if p.label in known_names), None)
               or next((p for p in ps if p.kind == "public"), None) or ps[0])
        for p in ps:
            if p is not win:
                no(p, f"alias of {win.label}")
        winners.append(win)
    by_name: dict[tuple[str, str], list[AlignRow]] = {}
    for p in winners:
        by_name.setdefault((p.unit, p.label), []).append(p)
    rows = []
    for p in winners:
        if (p.unit, p.label) in unmapped_copies:
            no(p, f"label also in {', '.join(unmapped_copies[(p.unit, p.label)])}, which "
                  f"SYSTEM.PAS links but no block maps: twin status undetermined")
            continue
        if (p.unit, p.label) in twins:
            q = qualified_name(p.module, p.label)
            if (p.unit, q) in named_at:
                no(p, f"name {q} already at {named_at[(p.unit, q)]}")
                continue
            if (p.unit, q) in label_at:
                no(p, f"name {q} is a label at {label_at[(p.unit, q)]}")
                continue
            others = [m for m in twins[(p.unit, p.label)] if m != p.module]
            ev = evidence(p, other_names.get((p.unit, p.module, p.label), []))
            ev += (f"; label {p.label} also in {', '.join(others)}: module-qualified name "
                   f"(spec addendum)")  # the evidence text the reviewed data carries
            # `where` assumes an .ASM label: `pas` kinds are not twins today (DF48/DF87 only)
            rows.append(SrcRow(p.unit, f"{p.unit_len:04x}", p.address, q, p.kind,
                               f"{p.module}.ASM:{p.line}", ev, "pending"))
            seen[id(p)] = f"proposed {q}"
            continue
        twins_here = by_name[(p.unit, p.label)]
        if len(twins_here) > 1:
            no(p, "name in modules " + ", ".join(sorted(t.module for t in twins_here)))
            continue
        if (p.unit, p.label) in named_at:
            no(p, f"name already at {named_at[(p.unit, p.label)]}")
            continue
        ext = "PAS" if p.kind == "pas" else "ASM"
        rows.append(SrcRow(p.unit, f"{p.unit_len:04x}", p.address, p.label, p.kind,
                           f"{p.module}.{ext}:{p.line}",
                           evidence(p, other_names.get((p.unit, p.module, p.label), [])),
                           "pending"))
        seen[id(p)] = f"proposed {p.label}"
    if outcomes is not None:
        outcomes.update(seen)
    return rows, np


def unmapped_twin_copies(placements: list[AlignRow], linked: list[str],
                         mapped: set[str], labels_of) -> dict[tuple[str, str], list[str]]:
    """(System, label) -> sorted modules of `linked` (SYSTEM.PAS's link list) that `mapped`
    (the modules of the version's mapped blocks and inserts) lacks and whose code labels
    (`labels_of(module)`: a set, or None for a module with no ASM source) include the label of
    a System code placement. A module can be linked into a version without rtlalign mapping its
    block (4.0's DF87: its block has no named entry and no unique content fit), so a label
    shared with it may be a two-module label that the align CSVs do not show."""
    code = {p.label for p in placements if p.unit == "System" and p.kind != "data"}
    out: dict[tuple[str, str], list[str]] = {}
    for m in linked:
        if m.upper() in {x.upper() for x in mapped}:
            continue
        labs = labels_of(m)
        if not labs:
            continue
        for lab in sorted(code & labs):
            out.setdefault(("System", lab), []).append(m)
    return {k: sorted(v) for k, v in out.items()}


def other_version_names(version: str, placements: list[AlignRow],
                        existing: dict[tuple[str, str], str]
                        ) -> dict[tuple[str, str, str], list[tuple[str, str]]]:
    """(unit, MODULE, label) -> [(version, name)] where `version`'s existing name at the
    label's placed address is another name."""
    out: dict[tuple[str, str, str], list[tuple[str, str]]] = {}
    for p in placements:
        if not p.address:
            continue
        n = existing.get((p.unit, p.address))
        if n is not None and n != p.label and not n.startswith("@"):
            out.setdefault((p.unit, p.module, p.label), []).append((version, n))
    return out


def break_row(crt: bytes, init: int | None, existing: dict[tuple[str, str], str],
              pas_line: int | None) -> tuple[SrcRow | None, str | None]:
    """7.x `Crt.Break` (CRT.PAS's `procedure Break;`, a Pascal routine with no ASM label):
    (a pending `pas` row at Crt offset 0, None) when bytes lie before @init (`init`) and end in
    a near RET (C3) and offset 0 has no name; else (None, the reason it is not proposed)."""
    if pas_line is None:
        return None, "no `procedure Break;` in CRT.PAS"
    if not init:
        return None, "no bytes before @init"
    if crt[init - 1] != 0xC3:
        return None, f"the bytes before @init ({init:04x}) do not end in a near RET"
    if ("Crt", "0000:0000") in existing:
        return None, f"address named {existing[('Crt', '0000:0000')]}"
    ev = (f"pas; CRT.PAS procedure, not aligned (no ASM label); Crt offset 0000-{init - 1:04x} "
          f"lies before @init ({init:04x}) and ends in a near RET at {init - 1:04x}; "
          f"the reviewer decides (spec gap 4)")  # evidence text as in the reviewed data
    return SrcRow("Crt", f"{len(crt):04x}", "0000:0000", "Break", "pas", f"CRT.PAS:{pas_line}",
                  ev, "pending"), None


def sort_key(s: SrcRow) -> tuple[int, int]:
    return UNITS.index(s.unit), int(s.address.split(":")[1], 16)


NOTES_HEADER = ["slug", "unit", "label", "note"]
NOTE_PREFIX = "hand note: "


def read_notes(path, slug: str) -> dict[tuple[str, str], str]:
    """rtl-names-notes.csv (a derivation input, not shipped): {(unit, label): note} of `slug`. Hand-written evidence
    sentences, versioned so a batch is reproducible. Raises ValueError on a bad header or
    unit, a note not starting `hand note: ` or holding `; ` (the evidence separator), or a
    (slug, unit, label) listed twice."""
    with open(path, newline="") as f:
        r = csv.reader(f)
        if next(r, None) != NOTES_HEADER:
            raise ValueError(f"{path}: header is not {','.join(NOTES_HEADER)}")
        seen: set[tuple[str, str, str]] = set()
        out: dict[tuple[str, str], str] = {}
        for n, row in enumerate(r, 2):
            if len(row) != 4 or row[1] not in UNITS or not row[0] or not row[2]:
                raise ValueError(f"{path}:{n}: expected slug,unit (System|Crt),label,note")
            if not row[3].startswith(NOTE_PREFIX) or "; " in row[3]:
                raise ValueError(f"{path}:{n}: a note starts {NOTE_PREFIX!r} and holds no '; '")
            key = (row[0], row[1], row[2])
            if key in seen:
                raise ValueError(f"{path}:{n}: {' '.join(key)} listed twice")
            seen.add(key)
            if row[0] == slug:
                out[(row[1], row[2])] = row[3]
        return out


REJECTS_HEADER = ["slug", "unit", "address", "name", "reason"]


def read_rejects(path, slug: str) -> dict[tuple[str, str, str], str]:
    """rtl-rejects.csv (a derivation input, not shipped): {(unit, address, name): reason} of `slug`. Rows an independent
    review rejected, so that regenerating the batch does not propose them again (the review's
    reason, in prose). Raises ValueError on a bad header or unit, an empty reason, or a
    (slug, unit, address, name) listed twice."""
    with open(path, newline="") as f:
        r = csv.reader(f)
        if next(r, None) != REJECTS_HEADER:
            raise ValueError(f"{path}: header is not {','.join(REJECTS_HEADER)}")
        seen: set[tuple[str, str, str, str]] = set()
        out: dict[tuple[str, str, str], str] = {}
        for n, row in enumerate(r, 2):
            if len(row) != 5 or row[1] not in UNITS or not all(x.strip() for x in row):
                raise ValueError(f"{path}:{n}: expected slug,unit (System|Crt),address,name,reason")
            key = (row[0], row[1], row[2], row[3])
            if key in seen:
                raise ValueError(f"{path}:{n}: {' '.join(key)} listed twice")
            seen.add(key)
            if row[0] == slug:
                out[(row[1], row[2], row[3])] = row[4]
        return out


def read_known(path: Path) -> set[str]:
    return {ln.strip() for ln in path.read_text().splitlines() if ln.strip()}
