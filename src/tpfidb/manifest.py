"""Input manifest: which archives feed the database, and their checksums."""

import csv
import hashlib
from dataclasses import dataclass
from pathlib import Path

VALID_TIERS = (1, 2, 3)


@dataclass(frozen=True)
class ManifestRow:
    archive: str
    sha256: str
    version: str
    release_date: str
    tier: int
    image_formats: str


def load(path: Path) -> list[ManifestRow]:
    rows = []
    with open(path, newline="", encoding="utf-8-sig") as f:
        for rec in csv.DictReader(f):
            rows.append(
                ManifestRow(
                    archive=rec["archive"],
                    sha256=rec["sha256"].lower(),
                    version=rec["version"],
                    release_date=rec["release_date"],
                    tier=int(rec["tier"]),
                    image_formats=rec["image_formats"],
                )
            )
    return rows


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check(rows: list[ManifestRow], archive_dir: Path) -> list[str]:
    """Return problems found; an empty list means the manifest is OK."""
    problems = []
    seen = set()
    for row in rows:
        if row.archive in seen:
            problems.append(f"{row.archive}: duplicate manifest row")
            continue
        seen.add(row.archive)
        if row.tier not in VALID_TIERS:
            problems.append(f"{row.archive}: tier {row.tier} not in {VALID_TIERS}")
        path = archive_dir / row.archive
        if not path.is_file():
            problems.append(f"{row.archive}: file missing in {archive_dir}")
            continue
        actual = _sha256(path)
        if actual != row.sha256.lower():
            problems.append(
                f"{row.archive}: sha256 mismatch (manifest {row.sha256}, actual {actual})"
            )
    return problems
