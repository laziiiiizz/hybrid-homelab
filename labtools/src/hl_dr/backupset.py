"""Verify a backup set: manifest.json + SHA256SUMS + files.

manifest.json keys are provisional until the IGA ad-proof layout is known:
format_version, set_id, source_role, created_at, files[{path, sha256, bytes}].
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path, PurePosixPath
from typing import Any

from hl_detect.errors import FixtureError
from hl_detect.windows import parse_ts

SUMS_LINE = re.compile(r"^(?P<h>[0-9a-fA-F]{64}) [ *](?P<p>[^\r\n]+)$")
CONTROL_FILES = frozenset({"manifest.json", "SHA256SUMS"})
MAX_MANIFEST_BYTES = 5_000_000


@dataclass(frozen=True)
class SetReport:
    set_id: str
    created_at: datetime | None
    files_ok: int
    problems: tuple[str, ...]
    entries: tuple[dict[str, Any], ...] = ()  # file entries that were hashed and matched

    @property
    def ok(self) -> bool:
        return not self.problems


def safe_rel(path: str) -> PurePosixPath:
    p = PurePosixPath(path)
    # ':' blocks Windows drive-relative paths and NTFS alternate data streams
    if (
        not path
        or p.is_absolute()
        or ".." in p.parts
        or "\\" in path
        or ":" in path
        or path.startswith("~")
    ):
        raise FixtureError(f"unsafe path {path!r}")
    return p


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _read_manifest(root: Path) -> dict[str, Any]:
    mp = root / "manifest.json"
    if mp.is_symlink() or not mp.is_file():
        raise FixtureError("manifest.json missing")
    with mp.open("rb") as fh:
        data = fh.read(MAX_MANIFEST_BYTES + 1)
    if len(data) > MAX_MANIFEST_BYTES:
        raise FixtureError("manifest.json too large")
    raw = json.loads(data.decode("utf-8"))
    if not isinstance(raw, dict) or raw.get("format_version") != 1:
        raise FixtureError("manifest.json: format_version 1 expected")
    if not isinstance(raw.get("files"), list):
        raise FixtureError("manifest.json: files list required")
    return raw


def _read_sums(root: Path) -> dict[str, str]:
    sp = root / "SHA256SUMS"
    if sp.is_symlink() or not sp.is_file():
        raise FixtureError("SHA256SUMS missing")
    out: dict[str, str] = {}
    with sp.open("rb") as fh:
        data = fh.read(MAX_MANIFEST_BYTES + 1)
    if len(data) > MAX_MANIFEST_BYTES:
        raise FixtureError("SHA256SUMS too large")
    for n, line in enumerate(data.decode("utf-8").splitlines(), start=1):
        m = SUMS_LINE.match(line)
        if not m:
            raise FixtureError(f"SHA256SUMS:{n}: not '<sha256>  <path>'")
        rel = str(safe_rel(m["p"]))
        if rel in out:
            raise FixtureError(f"SHA256SUMS:{n}: duplicate path {rel}")
        out[rel] = m["h"].lower()  # Get-FileHash prints upper case
    return out


def verify_set(root: Path) -> SetReport:
    problems: list[str] = []
    try:
        manifest = _read_manifest(root)
        sums = _read_sums(root)
    except (FixtureError, ValueError) as exc:
        return SetReport(root.name, None, 0, (f"unreadable: {exc}",))
    set_id = str(manifest.get("set_id", ""))
    if set_id != root.name:
        problems.append(f"set_id {set_id!r} does not match folder {root.name!r}")
    try:
        created = parse_ts(manifest.get("created_at"), "manifest.created_at")
    except FixtureError as exc:
        problems.append(str(exc))
        created = None
    listed: dict[str, dict[str, Any]] = {}
    for entry in manifest["files"]:
        if not (
            isinstance(entry, dict)
            and isinstance(entry.get("path"), str)
            and isinstance(entry.get("sha256"), str)
            and re.fullmatch(r"[0-9a-f]{64}", entry["sha256"])
            and isinstance(entry.get("bytes"), int)
            and not isinstance(entry["bytes"], bool)
            and entry["bytes"] >= 0
        ):
            problems.append("manifest: entry needs path, lower-case sha256 and integer bytes")
            continue
        try:
            rel = str(safe_rel(str(entry.get("path", ""))))
        except FixtureError as exc:
            problems.append(f"manifest: {exc}")
            continue
        if rel in listed or rel in CONTROL_FILES:
            problems.append(f"manifest: duplicate or reserved path {rel}")
            continue
        listed[rel] = entry
    if set(listed) != set(sums):
        for rel in sorted(set(listed) - set(sums)):
            problems.append(f"{rel}: in manifest, not in SHA256SUMS")
        for rel in sorted(set(sums) - set(listed)):
            problems.append(f"{rel}: in SHA256SUMS, not in manifest")
    if not listed:
        problems.append("set lists no files")
    ok = 0
    good: list[dict[str, Any]] = []
    root_resolved = root.resolve()
    for rel, entry in sorted(listed.items()):
        f = root / rel
        if f.is_symlink() or not f.is_file():
            problems.append(f"{rel}: missing or not a regular file")
            continue
        if root_resolved not in f.resolve().parents:
            problems.append(f"{rel}: resolves outside the set")
            continue
        digest = sha256_file(f)
        if digest != entry.get("sha256") or digest != sums.get(rel, digest):
            problems.append(f"{rel}: SHA-256 mismatch")
            continue
        if f.stat().st_size != entry.get("bytes"):
            problems.append(f"{rel}: size mismatch")
            continue
        ok += 1
        good.append(entry)
    on_disk = {
        str(p.relative_to(root)).replace("\\", "/")
        for p in root.rglob("*")
        if p.is_file() or p.is_symlink()
    } - CONTROL_FILES
    for rel in sorted(on_disk - set(listed)):
        problems.append(f"{rel}: present but not listed")
    return SetReport(set_id or root.name, created, ok, tuple(problems), tuple(good))


def check_required(report: SetReport, required: list[str]) -> list[str]:
    have = {e["path"] for e in report.entries}
    return [f"required file missing from set: {r}" for r in required if r not in have]


def check_rpo(report: SetReport, as_of: datetime, rpo: timedelta) -> list[str]:
    if report.created_at is None:
        return ["no creation time: RPO cannot be shown"]
    age = as_of - report.created_at
    if age < timedelta(0):
        return [f"created_at {report.created_at.isoformat()} is in the future"]
    return [] if age <= rpo else [f"newest good set is {age} old; RPO {rpo}"]


def check_retention(created: list[datetime], as_of: datetime, days: int) -> list[str]:
    """Require at least one verified set on each of the last `days` UTC days, today included."""
    have = {c.date() for c in created}
    missing = [
        (as_of - timedelta(days=i)).date()
        for i in range(days)
        if (as_of - timedelta(days=i)).date() not in have
    ]
    return [f"no verified set for {d.isoformat()}" for d in sorted(missing)]
