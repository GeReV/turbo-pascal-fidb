"""tpcompile: compile one Turbo Pascal program with a given TP install, under DOSBox-X.

Why it exists: every probe must be built the same way under 6.0, 7.0 and 7.01, and a
failed build must never leave an earlier run's EXE or MAP looking like this run's output.
DOSBox-X does not pass TPC's errorlevel back, so success is judged from files alone.

The build runs in a fresh, space-free work directory under $TMPDIR holding only TPC.EXE,
TURBO.TPL, the install's *.TPU and the *.PAS files beside the source (so a program and its
own units build together). The command is `TPC /GD /Q /B [/$X...] NAME.PAS > TPC.LOG`.
Success needs NAME.EXE and NAME.MAP both non-empty and written during this run (check_fresh)
and no `Error N:` line in TPC's output. Before the build, the output directory's NAME.EXE, .MAP,
.OVR, TPC.LOG and TPC.CMD are deleted, so a failed run leaves none of them behind.

Timestamps: DOSBox-X stamps files from the DOS clock, in 2-second steps and lagging the
host clock (measured 2026-12-08, 20 runs: an output's mtime was 1.0-2.8 s BEFORE the host
time at which the run started). So "the start of the run" is not taken from the host: the
batch's first line writes START.TXT, and an output is fresh when its mtime is not before
that marker's, both stamps coming from the same DOS clock.

TP 4.0 (TURBO.TPL's System unit signed `TPU0`): TPC 4.0 has no /G switch and writes no map.
`TPC /Q /B /$T+ [/$X...] NAME.PAS > TPC.LOG` writes NAME.TPM, then `TPMAP NAME > TPMAP.LOG`
turns it into NAME.MAP (segment table, then "Publics by Value"; parsed by tpmap unchanged).
The install must ship TPMAP.EXE. NAME.TPM must be fresh, and NAME.MAP fresh and holding a
segment table (check_map); TPMAP.LOG is kept beside TPC.LOG, and TPC.CMD has both lines.
Measured: the /$T+ EXE is byte-identical to a plain `TPC /Q /B NAME.PAS` build (tested).
"""

import os
import re
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path

from tpfidb import dosrun, tpmap

_ERROR = re.compile(r"\bError \d+:")
_NAME83 = re.compile(r"^[A-Z0-9_]{1,8}$")
_TPM_SIGNATURE = b"TPU0"  # TP 4.0's unit signature: the TPM/TPMAP route


class CompileError(RuntimeError):
    pass


@dataclass
class CompileResult:
    outputs: list[Path]  # files copied to the output directory
    command: str         # the DOS command line run


def error_lines(log: str) -> list[str]:
    """TPC's `FILE(line): Error N: text` (or bare `Error N: text`) lines, stripped."""
    return [ln.strip() for ln in log.splitlines() if _ERROR.search(ln)]


def check_fresh(paths: list[Path], start: float) -> None:
    """Raise CompileError unless every path exists, is non-empty and has mtime >= start."""
    for p in paths:
        if not p.exists():
            raise CompileError(f"{p.name} was not written")
        st = p.stat()
        if st.st_size == 0:
            raise CompileError(f"{p.name} is empty")
        mtime = st.st_mtime
        if mtime < start:
            raise CompileError(f"{p.name} is stale: mtime {mtime:.0f} before run start {start:.0f}")


def check_map(path: Path, start: float = 0.0) -> None:
    """Raise CompileError unless the map is fresh (check_fresh) and has a segment table: at
    least one `start stop length name class` row (tpmap.has_segment_table)."""
    check_fresh([path], start)
    text = path.read_text("latin-1")
    if not tpmap.has_segment_table(text):
        raise CompileError(f"{path.name} has no segment table")


def uses_tpm_route(tp: Path) -> bool:
    """True for a TP 4.0 install: its TURBO.TPL starts with the `TPU0` System unit."""
    tpl = _find(Path(tp), "TURBO.TPL")
    if tpl is None:
        return False
    with open(tpl, "rb") as f:
        return f.read(4) == _TPM_SIGNATURE


def _find(d: Path, name: str) -> Path | None:
    return next((p for p in d.iterdir() if p.name.upper() == name.upper()), None)


def compile_probe(tp: Path, src: Path, out: Path, defines: list[str] | None = None,
                  timeout_s: int = 300) -> CompileResult:
    tp, src, out = Path(tp), Path(src), Path(out)
    name = src.stem.upper()
    if src.suffix.upper() != ".PAS" or not _NAME83.match(name):
        raise ValueError(f"source must be an 8.3 NAME.PAS: {src}")
    if not src.is_file():
        raise ValueError(f"no such source: {src}")
    if not tp.is_dir():
        raise ValueError(f"no such TP install: {tp}")
    for f in ("TPC.EXE", "TURBO.TPL"):
        if _find(tp, f) is None:
            raise ValueError(f"{tp} has no {f}")
    tpm = uses_tpm_route(tp)
    if tpm and _find(tp, "TPMAP.EXE") is None:
        raise ValueError(f"{tp} is a TP 4.0 install (TPU0) but has no TPMAP.EXE")
    defines = list(defines or [])
    for d in defines:
        if not re.fullmatch(r"[A-Za-z][+-]", d):
            raise ValueError(f"--define takes a switch like E- or N+: {d!r}")

    out.mkdir(parents=True, exist_ok=True)
    for ext in (".EXE", ".MAP", ".OVR"):
        stale = _find(out, name + ext)
        if stale is not None:
            stale.unlink()
    for f in ("TPC.LOG", "TPC.CMD", "TPMAP.LOG"):
        stale = _find(out, f)
        if stale is not None:
            stale.unlink()

    base = Path(os.environ.get("TMPDIR") or tempfile.gettempdir())
    work = Path(tempfile.mkdtemp(prefix="tpc.", dir=base))
    try:
        if " " in str(work.resolve()):
            raise CompileError(f"work dir path contains a space: {work}")
        for p in tp.iterdir():
            if p.name.upper() in ("TPC.EXE", "TURBO.TPL") or p.suffix.upper() == ".TPU" \
                    or (tpm and p.name.upper() == "TPMAP.EXE"):
                shutil.copy2(p, work / p.name.upper())
        for p in src.parent.iterdir():
            if p.is_file() and p.suffix.upper() == ".PAS":
                shutil.copyfile(p, work / p.name.upper())  # copyfile: mtime = now, not the source's

        switches = "".join(f" /${d.upper()}" for d in defines)
        if tpm:
            command = f"TPC /Q /B /$T+{switches} {name}.PAS"
            tpmap_command = f"TPMAP {name}"
            lines = [f"{command} > TPC.LOG", f"{tpmap_command} > TPMAP.LOG"]
        else:
            command = f"TPC /GD /Q /B{switches} {name}.PAS"
            lines = [f"{command} > TPC.LOG"]
        r = dosrun.run_dos(work, ["ECHO start> START.TXT"] + lines, timeout_s=timeout_s)
        log_path = _find(work, "TPC.LOG")
        log = log_path.read_text("cp437") if log_path else ""
        if r.returncode == 124:
            raise CompileError(f"TPC timed out after {timeout_s} s")
        if r.returncode != 0:
            raise CompileError(f"DOSBox-X failed (status {r.returncode}): {r.log.strip()[-500:]}")
        errors = error_lines(log)
        if errors:
            raise CompileError("\n".join(errors))
        marker = _find(work, "START.TXT")
        if marker is None:
            raise CompileError("the batch did not write its START.TXT marker")
        start = marker.stat().st_mtime
        try:
            if tpm:
                check_fresh([work / f"{name}.EXE", work / f"{name}.TPM"], start)
            else:
                check_fresh([work / f"{name}.EXE", work / f"{name}.MAP"], start)
        except CompileError as e:
            raise CompileError(f"{e}; TPC said:\n{log.strip()}") from None
        if tpm:
            mlog_path = _find(work, "TPMAP.LOG")
            mlog = mlog_path.read_text("cp437") if mlog_path else ""
            try:
                check_map(work / f"{name}.MAP", start)
            except CompileError as e:
                raise CompileError(f"{e}; TPMAP said:\n{mlog.strip()}") from None
            command = f"{command}\n{tpmap_command}"

        outputs = []
        for f in (f"{name}.EXE", f"{name}.MAP", f"{name}.OVR", "TPC.LOG", "TPMAP.LOG"):
            p = _find(work, f)
            if p is not None:
                shutil.copy2(p, out / f)
                outputs.append(out / f)
        (out / "TPC.CMD").write_text(command + "\n")
        outputs.append(out / "TPC.CMD")
        return CompileResult(outputs, command)
    finally:
        shutil.rmtree(work, ignore_errors=True)
