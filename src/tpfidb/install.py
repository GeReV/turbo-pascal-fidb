"""Install one Turbo Pascal version: unpack its distribution zips into one flat directory.

Why it exists: the floppy images hold the product as many inner .ZIP files (PKWARE implode,
which Python's zipfile cannot read) spread over several disks, plus a few loose files. The
DOS compiler and our probes need one flat, space-free directory (`local/tp/<slug>/`).

Input is one or more `extract` output dirs: `<dir>/files/<disk>/*` (tpunarc output has the
same layout, one `<disk>` per archive). Disk dir names must be distinct across the dirs, so
each file's origin `<disk>/<file>` names it unambiguously. Every `*.ZIP` there is unpacked
(host unzip, via extract's vetted unpacker); every other file is copied. All members land
flat in OUT under their UPPER-CASED base name. The same name arriving twice with identical
bytes is kept once; with different bytes it is refused (InstallConflict names both sources).
`skip` leaves named zips out (the only way past a conflict). Names are compared case-insensitively. OUT/INSTALL.CSV records `name,sha256,from`.
"""

from __future__ import annotations

import csv
import hashlib
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from tpfidb import extract

INDEX_NAME = "INSTALL.CSV"


class InstallError(Exception):
    """The version could not be installed."""


class InstallConflict(InstallError):
    """One name, two different contents."""


class OutputNotEmpty(InstallError):
    """OUT exists and is not an empty directory."""


@dataclass
class InstallResult:
    files: dict[str, str] = field(default_factory=dict)  # UPPER name -> sha256
    sources: dict[str, str] = field(default_factory=dict)  # UPPER name -> "<disk>/<zip or file>"
    skipped: list[str] = field(default_factory=list)  # "<disk>/<zip>" left out by request


def _sha(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 16):
            h.update(chunk)
    return h.hexdigest()


def _add(res: InstallResult, out: Path, src: Path, name: str, origin: str) -> None:
    key = name.upper()
    digest = _sha(src)
    if key == INDEX_NAME:
        raise InstallError(f"{origin}: member name collides with {INDEX_NAME}")
    if key in res.files:
        if res.files[key] != digest:
            raise InstallConflict(
                f"{key}: differs between {res.sources[key]} and {origin}"
            )
        return
    shutil.copyfile(src, out / key)
    res.files[key] = digest
    res.sources[key] = origin


def install_version(
    extract_dirs: list[Path], out: Path, skip: frozenset[str] | set[str] = frozenset()
) -> InstallResult:
    """`extract_dirs`: one or more extract output dirs, read in order.
    `skip`: base names (case-insensitive) of inner zips to leave out; recorded in
    InstallResult.skipped so a deliberate omission is never silent."""
    if isinstance(extract_dirs, (str, Path)):
        raise TypeError("extract_dirs must be a list of directories")
    skip_l = {n.lower() for n in skip}
    out = Path(out)
    if not extract_dirs:
        raise InstallError("no extract dirs given")
    disks: list[Path] = []
    seen: dict[str, Path] = {}
    for extract_dir in map(Path, extract_dirs):
        these = sorted(p for p in (extract_dir / "files").glob("*") if p.is_dir())
        if not these:
            raise InstallError(f"{extract_dir}: no files/<disk>/ directories")
        for d in these:
            if d.name in seen:
                raise InstallError(
                    f"disk dir {d.name!r} is in both {seen[d.name]} and {extract_dir}"
                )
            seen[d.name] = extract_dir
        disks += these
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        raise OutputNotEmpty(f"{out} exists and is not empty")

    res = InstallResult()
    # Stage first so a refusal leaves no half-populated OUT behind.
    with tempfile.TemporaryDirectory() as td:
        stage = Path(td) / "stage"
        stage.mkdir()
        for disk in disks:
            for item in sorted(disk.iterdir()):
                if not item.is_file():
                    continue
                origin = f"{disk.name}/{item.name}"
                if item.name.lower() in skip_l:
                    res.skipped.append(origin)
                    continue
                if item.suffix.lower() == ".zip":
                    unz = Path(td) / "unz"
                    unz.mkdir()
                    listing = extract.Listing()
                    try:
                        names = extract._unpack_zip(item, unz, listing)
                    except extract.ExtractError as e:
                        raise InstallError(f"{origin}: {e}") from e
                    if listing.skipped:
                        path, why = listing.skipped[0]
                        raise InstallError(f"{origin}: refused member {path!r}: {why}")
                    for name in names:
                        _add(res, stage, unz / name, Path(name).name, origin)
                    shutil.rmtree(unz)
                else:
                    _add(res, stage, item, item.name, origin)
        out.mkdir(parents=True, exist_ok=True)
        for p in stage.iterdir():
            shutil.copyfile(p, out / p.name)
    with open(out / INDEX_NAME, "w", newline="") as f:
        w = csv.writer(f, lineterminator="\n")
        w.writerow(["name", "sha256", "from"])
        for name in sorted(res.files):
            w.writerow([name, res.files[name], res.sources[name]])
    return res
