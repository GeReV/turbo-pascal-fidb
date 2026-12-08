"""Extract .7z archives of floppy images into plain files.

Why it exists: the Borland inputs are untrusted .7z archives of raw disk
images. Every name that arrives from the archive, or from inside an image, is
attacker-controlled, so nothing is written until it has passed our own
path-safety check. py7zr has a guard too, but we do not rely on it: py7zr's
write-side guard can be bypassed and its read-side behaviour is not ours to
keep stable.

Layout under OUT:
    archive/<member path>        raw unpacked .7z (safe members only)
    files/<image-stem>/<path>    contents of each raw FAT image
    listing.json                 {"files": {...}, "skipped": [[path, reason]]}

Listing.files keys are POSIX paths relative to OUT/files, i.e.
"<image-stem>/<path in image>"; values are lower-case sha256 hex.

Case: names are written exactly as stored, never case-folded. DOS made the
fixture, so names on disk are upper-case 8.3; the image stem is the member's
file name minus its extension, in the case the archive gives it (FIX720.IMG
gives "FIX720"). Callers compare case-sensitively.

Image format is detected by content, not extension: a boot sector with 0x55AA
at offset 510 and a plausible BPB. IMD and TD0 (tier 3, deferred) raise
UnsupportedFormat naming each file.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

import py7zr
from pyfatfs.PyFatFS import PyFatFS

_CHUNK = 1 << 16
_DRIVE = re.compile(r"^[A-Za-z]:")


class ExtractError(Exception):
    """Archive or image could not be read."""


class OutputNotEmpty(ExtractError):
    """OUT exists and is not an empty directory."""


class UnsupportedFormat(ExtractError):
    def __init__(self, names: list[str]):
        self.names = names
        super().__init__("unsupported disk image format: " + ", ".join(names))


@dataclass
class Listing:
    files: dict[str, str] = field(default_factory=dict)
    skipped: list[tuple[str, str]] = field(default_factory=list)


def unsafe_reason(name: str) -> str | None:
    """Why a member name must not be written, or None if it is safe."""
    if not name:
        return "empty name"
    if "\0" in name:
        return "NUL in name"
    if "\\" in name:
        return "backslash in name"
    if name.startswith("/"):
        return "absolute path"
    if _DRIVE.match(name):
        return "drive-letter path"
    if ".." in PurePosixPath(name).parts:
        return "parent-directory component"
    return None


def _contained(base: Path, name: str) -> Path | None:
    """base/name resolved, or None if it escapes base."""
    root = base.resolve()
    dest = (root / name).resolve()
    if dest != root and root not in dest.parents:
        return None
    return dest


def _is_fat_boot_sector(head: bytes) -> bool:
    if len(head) < 512 or head[510:512] != b"\x55\xaa":
        return False
    bps = int.from_bytes(head[11:13], "little")
    spc = head[13]
    reserved = int.from_bytes(head[14:16], "little")
    nfats = head[16]
    root = int.from_bytes(head[17:19], "little")
    total = int.from_bytes(head[19:21], "little") or int.from_bytes(head[32:36], "little")
    return (
        bps in (512, 1024, 2048, 4096)
        and spc in (1, 2, 4, 8, 16, 32, 64, 128)
        and reserved >= 1
        and nfats in (1, 2)
        and root > 0
        and total > 0
    )


def _is_unsupported(name: str, head: bytes) -> bool:
    low = name.lower()
    return (
        low.endswith((".imd", ".td0"))
        or head.startswith(b"IMD ")
        or head[:2] in (b"TD", b"td")
        and low.endswith(".td0")
    )


def _sha256_copy(src, dest: Path) -> str:
    h = hashlib.sha256()
    dest.parent.mkdir(parents=True, exist_ok=True)
    with open(dest, "xb") as f:
        while True:
            chunk = src.read(_CHUNK)
            if not chunk:
                break
            h.update(chunk)
            f.write(chunk)
    return h.hexdigest()


def _extract_image(img: Path, stem: str, files_dir: Path, listing: Listing) -> None:
    base = files_dir / stem
    try:
        fs = PyFatFS(str(img), read_only=True)
    except Exception as e:  # pyfatfs raises assorted types on a bad BPB
        raise UnsupportedFormat([f"{img.name} ({e})"]) from e
    try:
        for path in sorted(fs.walk.files()):
            rel = path.lstrip("/")
            shown = f"{stem}/{rel}"
            reason = unsafe_reason(rel)
            dest = None if reason else _contained(base, rel)
            if reason is None and dest is None:
                reason = "escapes output directory"
            if reason is not None:
                listing.skipped.append((shown, reason))
                continue
            with fs.openbin(path) as src:
                listing.files[shown] = _sha256_copy(src, dest)
    finally:
        fs.close()


def extract_archive(archive: Path, out: Path) -> Listing:
    out = Path(out)
    if out.exists() and (not out.is_dir() or any(out.iterdir())):
        raise OutputNotEmpty(f"{out} exists and is not empty")
    arc_dir = out / "archive"
    files_dir = out / "files"
    arc_dir.mkdir(parents=True, exist_ok=True)
    files_dir.mkdir(exist_ok=True)

    listing = Listing()
    safe: list[str] = []
    try:
        with py7zr.SevenZipFile(archive) as z:
            for f in z.files:
                if f.is_directory:
                    continue
                reason = unsafe_reason(f.filename)
                if reason is None and f.is_symlink:
                    reason = "symlink"
                if reason is None and _contained(arc_dir, f.filename) is None:
                    reason = "escapes output directory"
                if reason is not None:
                    listing.skipped.append((f.filename, reason))
                else:
                    safe.append(f.filename)
            if safe:  # an empty targets list would mean "everything"
                z.extract(path=arc_dir, targets=safe)
    except py7zr.exceptions.ArchiveError as e:
        raise ExtractError(f"cannot read {archive}: {e}") from e

    images: list[tuple[str, Path]] = []
    unsupported: list[str] = []
    for name in safe:
        p = arc_dir / name
        with open(p, "rb") as f:
            head = f.read(512)
        if _is_unsupported(name, head):
            unsupported.append(name)
        elif _is_fat_boot_sector(head):
            images.append((name, p))
    if unsupported:
        raise UnsupportedFormat(unsupported)

    used: set[str] = set()
    for name, p in images:
        stem = PurePosixPath(name).stem
        if unsafe_reason(stem) is not None or stem in used:
            listing.skipped.append((name, "unusable or duplicate image stem"))
            continue
        used.add(stem)
        _extract_image(p, stem, files_dir, listing)

    listing.files = dict(sorted(listing.files.items()))
    (out / "listing.json").write_text(
        json.dumps(
            {"files": listing.files, "skipped": [list(s) for s in listing.skipped]},
            indent=2,
        )
        + "\n"
    )
    return listing
