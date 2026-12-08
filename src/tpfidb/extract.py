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

Image stem: the member's FULL path inside the archive, minus its last extension, with
"/" replaced by "_": "FIX720.IMG" -> "FIX720", "DISK1/DISK.IMG" -> "DISK1_DISK". So two
images with the same file name in different directories get distinct output dirs. If two
members still map to one stem ("A_B/C.IMG" and "A/B_C.IMG"), the second is skipped with a
reason; the first in archive order wins.

Skipped: EVERY archive member that is not extracted as a FAT image appears in
Listing.skipped with a reason, so nothing is dropped silently: unsafe names (see
unsafe_reason), "symlink", "escapes output directory", "nested archive (not extracted)"
(an inner .zip/.7z by extension or magic), "not a recognised disk image" (anything else),
and "image stem collides with <member>".

Listing.files keys are POSIX paths relative to OUT/files, i.e.
"<image-stem>/<path in image>"; values are lower-case sha256 hex.

Case: names are written exactly as stored, never case-folded. DOS made the
fixture, so names on disk are upper-case 8.3; the image stem is the member's
file name minus its extension, in the case the archive gives it (FIX720.IMG
gives "FIX720"). Callers compare case-sensitively.

Image format is detected by content, not extension: a FAT boot sector with a plausible
BPB (see _is_fat_boot_sector for the exact checks). The 0x55AA signature at offset 510 is
NOT required: some real floppy boot sectors lack it. IMD and TD0 (tier 3, deferred) raise
UnsupportedFormat naming each file ("<member> (unsupported format: IMD)").
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import tempfile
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
    # files: "<image-stem>/<path in image>" -> sha256; skipped: (member or path, reason)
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
    """A FAT12/16 boot sector, judged by its BPB alone (0x55AA is not required).

    All of these must hold (offsets are into the first sector):
      - at least 512 bytes available;
      - bytes per sector (11, u16) in 512/1024/2048/4096;
      - sectors per cluster (13, u8) a power of two in 1..128;
      - reserved sectors (14, u16) >= 1;
      - number of FATs (16, u8) is 1 or 2;
      - root directory entries (17, u16) > 0 (so FAT32 is out);
      - total sectors (19, u16, else 32, u32) > 0;
      - media descriptor (21, u8) is 0xF0 or >= 0xF8;
      - sectors per FAT (22, u16) > 0.
    A random file passing all nine is very unlikely; if the 0x55AA signature is absent the
    result is the same, only the checks above decide.
    """
    if len(head) < 512:
        return False
    bps = int.from_bytes(head[11:13], "little")
    spc = head[13]
    reserved = int.from_bytes(head[14:16], "little")
    nfats = head[16]
    root = int.from_bytes(head[17:19], "little")
    total = int.from_bytes(head[19:21], "little") or int.from_bytes(head[32:36], "little")
    media = head[21]
    spf = int.from_bytes(head[22:24], "little")
    return (
        bps in (512, 1024, 2048, 4096)
        and spc in (1, 2, 4, 8, 16, 32, 64, 128)
        and reserved >= 1
        and nfats in (1, 2)
        and root > 0
        and total > 0
        and (media == 0xF0 or media >= 0xF8)
        and spf > 0
    )


def _is_nested_archive(name: str, head: bytes) -> bool:
    return (
        name.lower().endswith((".zip", ".7z"))
        or head.startswith(b"PK\x03\x04")
        or head.startswith(b"7z\xbc\xaf\x27\x1c")
    )


def _unsupported_kind(name: str, head: bytes) -> str | None:
    low = name.lower()
    if low.endswith(".imd") or head.startswith(b"IMD "):
        return "IMD"
    if low.endswith(".td0"):
        return "TD0"
    return None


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
    """pyfatfs insists on the 0x55AA signature, which we do not. For an image without it,
    read a temporary copy with the signature patched in; the raw image stays untouched."""
    with open(img, "rb") as f:
        signed = f.read(512)[510:512] == b"\x55\xaa"
    if signed:
        _extract_fat(img, stem, files_dir, listing)
        return
    with tempfile.TemporaryDirectory() as td:
        patched = Path(td) / img.name
        shutil.copyfile(img, patched)
        with open(patched, "r+b") as f:
            f.seek(510)
            f.write(b"\x55\xaa")
        _extract_fat(patched, stem, files_dir, listing)


def _extract_fat(img: Path, stem: str, files_dir: Path, listing: Listing) -> None:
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
        kind = _unsupported_kind(name, head)
        if kind is not None:
            unsupported.append(f"{name} (unsupported format: {kind})")
        elif _is_nested_archive(name, head):
            listing.skipped.append((name, "nested archive (not extracted)"))
        elif _is_fat_boot_sector(head):
            images.append((name, p))
        else:
            listing.skipped.append((name, "not a recognised disk image"))
    if unsupported:
        raise UnsupportedFormat(unsupported)

    used: dict[str, str] = {}
    for name, p in images:
        pp = PurePosixPath(name)
        stem = "_".join(pp.parent.parts + (pp.stem,))
        if stem in used:
            listing.skipped.append((name, f"image stem {stem!r} collides with {used[stem]}"))
            continue
        used[stem] = name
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
