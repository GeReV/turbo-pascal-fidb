"""Run DOS commands headless under DOSBox-X.

Layout: the caller's directory is mounted as C:. The generated batch file, the
done-marker and the DOSBox-X output live in a private temp directory mounted as
D:, so nothing is added to the caller's directory. The commands go in the batch
file because DOSBox-X silently drops `-c` arguments beyond about 12.

DOSBox-X does not propagate a DOS program's errorlevel; callers detect success
through files the commands write (output EXE, map, redirected logs).
"""

import os
import shutil
import signal
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
DEFAULT_DOSBOX = Path(os.environ.get("TPFIDB_DOSBOX") or REPO / "local/toolchain/dosbox-x/dosbox-x")


@dataclass
class DosResult:
    # 0: batch ran to its end. 124: timed out and killed. 1: anything else wrong, i.e. DOSBox-X
    # exited nonzero (or by signal), or exited 0 without the batch reaching its done-marker
    # (e.g. a command line `EXIT` aborted the batch early).
    returncode: int
    log: str  # DOSBox-X stdout/stderr
    pids: list[int] = field(default_factory=list)  # process-group members killed on timeout


def _group_members(pgid: int) -> list[int]:
    out = []
    for p in Path("/proc").iterdir():
        if not p.name.isdigit():
            continue
        try:
            # field 5 of /proc/PID/stat (after the parenthesised comm) is pgrp
            rest = (p / "stat").read_text().rsplit(")", 1)[1].split()
            if int(rest[2]) == pgid:
                out.append(int(p.name))
        except (OSError, IndexError, ValueError):
            pass
    return out


def _kill_group(proc: subprocess.Popen) -> None:
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    proc.wait()


def run_dos(
    drive_c: Path,
    commands: list[str],
    timeout_s: int = 120,
    dosbox: Path = DEFAULT_DOSBOX,
) -> DosResult:
    drive_c = Path(drive_c).resolve()
    scratch = Path(tempfile.mkdtemp(prefix="dosrun."))
    try:
        body = ["@ECHO OFF", "C:"] + list(commands) + ["ECHO done> D:\\DONE.TXT", "EXIT"]
        (scratch / "RUN.BAT").write_bytes(("\r\n".join(body) + "\r\n").encode("cp437"))
        env = dict(os.environ, SDL_VIDEODRIVER="dummy", SDL_AUDIODRIVER="dummy")
        argv = [
            str(dosbox), "-defaultconf", "-nopromptfolder", "-nogui", "-silent",
            "-c", f"mount c {drive_c}", "-c", f"mount d {scratch}", "-c", "d:\\RUN.BAT",
        ]  # fmt: skip
        proc = subprocess.Popen(
            argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, start_new_session=True,
        )  # fmt: skip
        pids: list[int] = []
        finished = False  # True once the child was reaped on a path that needs no kill
        try:
            try:
                out, _ = proc.communicate(timeout=timeout_s)
                finished = True
                rc = proc.returncode
                if rc != 0 or not (scratch / "DONE.TXT").exists():
                    rc = 1  # DOSBox-X failed, or the batch aborted before its done-marker
            except subprocess.TimeoutExpired:
                pids = _group_members(proc.pid) or [proc.pid]
                _kill_group(proc)
                finished = True
                try:
                    out, _ = proc.communicate(timeout=5)  # bounded: an escaped child may hold the pipe
                except subprocess.TimeoutExpired:
                    out = b""
                rc = 124
        finally:
            if not finished:
                # Any other exit (Ctrl-C, SIGTERM-derived exception, error): never orphan DOSBox-X.
                _kill_group(proc)
        return DosResult(rc, out.decode("utf-8", "replace"), pids)
    finally:
        shutil.rmtree(scratch, ignore_errors=True)
