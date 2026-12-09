"""syspas: list the `external` declarations of Borland's SYSTEM.PAS in compiler order.

Why it exists: the TP compiler binds System's standard routines by their position in the
unit's entry table, and SYSTEM.PAS says so ("the compiler depends upon the order of
declaration"). The k-th *active* external therefore names entry k of the System TPU
(`tpu.Entry.index`, 1-based), which gives the otherwise anonymous entries their names.

Conditional compilation is honoured: {$IFDEF X}, {$IFNDEF X}, {$ELSE}, {$ENDIF}, nested,
symbols case-insensitive. Real mode defines only MSDOS. Any other conditional directive
({$IFOPT}, {$IF}, ...), an unbalanced/unclosed conditional, an unterminated comment, or an
`external` that cannot be parsed raises ValueError: nothing is skipped silently.

Forms handled: `procedure|function Name[(params)][: T]; [far;|near;|export;|...] external
{MODS};` (possibly across lines), giving module = text of the comment; and
`external 'DLL' index $N;`, giving module = the DLL name (only occurs in the Windows branch).

Usage: parse_externals(text, {"MSDOS"}) -> [External(index, name, module), ...]
"""

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class External:
    index: int  # 1-based over active externals
    name: str
    module: str


_MODIFIERS = {"far", "near", "export", "interrupt", "inline", "assembler", "forward"}
_KEYWORD = re.compile(r"\b(?:procedure|function)\b", re.I)
_EXTERNAL = re.compile(r"\bexternal\b", re.I)
_PLACEHOLDER = re.compile(r"\x01(\d+)\x02")


def _active_code(text: str, defines: set[str]) -> tuple[str, list[str]]:
    """Return active code with comments replaced by \\x01N\\x02 placeholders, and the comments."""
    defs = {d.upper() for d in defines}
    stack: list[tuple[bool, bool]] = []  # (parent_active, cond_value)
    active = True
    out: list[str] = []
    comments: list[str] = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c == "{" or text.startswith("(*", i):
            close = "}" if c == "{" else "*)"
            start = i + (1 if c == "{" else 2)
            end = text.find(close, start)
            if end < 0:
                raise ValueError(f"unterminated comment at offset {i}")
            body = text[start:end]
            i = end + len(close)
            m = re.match(r"\$(\w+)\s*(\w*)", body)
            if m:
                d, arg = m.group(1).upper(), m.group(2).upper()
                if d in ("IFDEF", "IFNDEF"):
                    value = (arg in defs) == (d == "IFDEF")
                    stack.append((active, value))
                    active = active and value
                elif d == "ELSE":
                    if not stack:
                        raise ValueError(f"{{$ELSE}} without conditional at offset {i}")
                    parent, value = stack[-1]
                    stack[-1] = (parent, not value)
                    active = parent and not value
                elif d == "ENDIF":
                    if not stack:
                        raise ValueError(f"unbalanced {{$ENDIF}} at offset {i}")
                    active = stack.pop()[0]
                elif d.startswith("IF") or d == "ELSEIF":
                    raise ValueError(f"unsupported conditional {{${d}}} at offset {i}")
                continue  # other directives ({$L ..}, {$C ..}) are not code
            if active:
                comments.append(body.strip())
                out.append(f"\x01{len(comments) - 1}\x02")
            continue
        if c == "'":
            end = i + 1
            while True:
                end = text.find("'", end)
                if end < 0:
                    raise ValueError(f"unterminated string at offset {i}")
                if text.startswith("''", end):
                    end += 2
                    continue
                break
            if active:
                out.append(text[i : end + 1])
            i = end + 1
            continue
        if active:
            out.append(c)
        i += 1
    if stack:
        raise ValueError("unclosed conditional at end of input")
    return "".join(out), comments


def _depth0_semicolons(s: str) -> list[int]:
    depth = 0
    hits = []
    for k, ch in enumerate(s):
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif ch == ";" and depth == 0:
            hits.append(k)
    return hits


def parse_externals(text: str, defines: set[str]) -> list[External]:
    code, comments = _active_code(text, defines)
    result: list[External] = []
    for m in _EXTERNAL.finditer(code):
        where = f"external at active-code offset {m.start()}"
        kws = list(_KEYWORD.finditer(code, 0, m.start()))
        if not kws:
            raise ValueError(f"{where}: no preceding procedure/function")
        kw = kws[-1]
        head = code[kw.end() : m.start()]
        nm = re.match(r"\s*([A-Za-z_]\w*)", head)
        if not nm:
            raise ValueError(f"{where}: no routine name")
        rest = head[nm.end() :]
        # After the first depth-0 `;` (end of the heading), only bare modifiers may precede
        # `external`.
        segs = [rest[a:b] for a, b in zip([0] + [x + 1 for x in _depth0_semicolons(rest)],
                                          _depth0_semicolons(rest) + [len(rest)])]
        for seg in segs[1:]:
            if seg.strip().lower() not in _MODIFIERS and seg.strip():
                raise ValueError(f"{where}: unexpected text before external in {nm.group(1)}")
        tail_end = code.find(";", m.end())
        if tail_end < 0:
            raise ValueError(f"{where}: missing ';' after external")
        tail = code[m.end() : tail_end].strip()
        cm = _PLACEHOLDER.fullmatch(tail)
        dm = re.fullmatch(r"'([^']+)'\s+index\s+\$?[0-9A-Fa-f]+", tail)
        if cm:
            module = comments[int(cm.group(1))]
        elif dm:
            module = dm.group(1)
        else:
            raise ValueError(f"{where}: cannot parse external clause for {nm.group(1)}: {tail!r}")
        if not module:
            raise ValueError(f"{where}: empty module for {nm.group(1)}")
        result.append(External(len(result) + 1, nm.group(1), module))
    return result
