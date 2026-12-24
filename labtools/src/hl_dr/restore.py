"""Accept or reject a restore test from its evidence record. Fails closed on missing evidence."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any

from hl_detect.errors import FixtureError
from hl_detect.windows import parse_ts

from .backupset import safe_rel, sha256_file


@dataclass(frozen=True)
class RestoreVerdict:
    restore_id: str
    accepted: bool
    duration: timedelta | None
    reasons: tuple[str, ...]


def evaluate_restore(
    record: dict[str, Any],
    manifest_files: list[dict[str, Any]],
    restored_root: Path | None,
    rto: timedelta,
    mandatory_checks: frozenset[str],
    evidence_root: Path | None = None,
) -> RestoreVerdict:
    rid = str(record.get("restore_id", "?"))
    reasons: list[str] = []
    if not mandatory_checks:
        reasons.append("no mandatory checks configured")
    if not manifest_files:
        reasons.append("source set lists no files")
    duration = None
    try:
        start = parse_ts(record.get("started_at"), rid)
        end = parse_ts(record.get("finished_at"), rid)
        duration = end - start
        if duration < timedelta(0):
            reasons.append("finished before it started")
        elif duration > rto:
            reasons.append(f"took {duration}; RTO {rto}")
    except FixtureError as exc:
        reasons.append(str(exc))

    checks = record.get("checks")
    if not isinstance(checks, list):
        checks = []
        reasons.append("no checks recorded")
    seen: dict[str, bool] = {}
    for c in checks:
        if not isinstance(c, dict) or not isinstance(c.get("name"), str):
            reasons.append("malformed check entry")
            continue
        if c.get("passed") is not True:
            reasons.append(f"check failed: {c['name']}")
        ev_problem = _evidence_problem(c.get("evidence"), evidence_root)
        if ev_problem:
            reasons.append(f"check without valid evidence: {c['name']} ({ev_problem})")
        seen[c["name"]] = c.get("passed") is True and ev_problem is None
    for name in sorted(mandatory_checks - set(seen)):
        reasons.append(f"mandatory check missing: {name}")

    if restored_root is None:
        reasons.append("restored data not provided for hash comparison")
    else:
        expected_paths: set[str] = set()
        for entry in manifest_files:
            try:
                rel = safe_rel(str(entry.get("path", "")))
            except FixtureError as exc:
                reasons.append(str(exc))
                continue
            expected_paths.add(rel.as_posix())
            f = restored_root / rel
            if f.is_symlink() or not f.is_file():
                reasons.append(f"restored file missing: {rel}")
            elif restored_root.resolve() not in f.resolve().parents:
                reasons.append(f"restored file resolves outside the restore: {rel}")
            elif sha256_file(f) != entry.get("sha256"):
                reasons.append(f"restored file differs from backup: {rel}")
        # Compare the payload inventory as well as each expected file's hash.
        # An old or injected file must not silently survive a restore into a dirty folder.
        present_paths = {
            p.relative_to(restored_root).as_posix()
            for p in restored_root.rglob("*")
            if p.is_symlink() or not p.is_dir()
        }
        for rel in sorted(present_paths - expected_paths):
            reasons.append(f"restored file not in backup: {rel}")
    return RestoreVerdict(rid, not reasons, duration, tuple(reasons))


def _evidence_problem(ev: Any, root: Path | None) -> str | None:
    # evidence = {"path": relative file, "sha256": its hash}; the file must exist and match
    if not isinstance(ev, dict) or not isinstance(ev.get("path"), str):
        return "evidence must name a file and its sha256"
    if root is None:
        return "no evidence folder provided"
    try:
        rel = safe_rel(ev["path"])
    except FixtureError as exc:
        return str(exc)
    f = root / rel
    if f.is_symlink() or not f.is_file() or root.resolve() not in f.resolve().parents:
        return "evidence file missing"
    if f.stat().st_size == 0:
        return "evidence file empty"
    if sha256_file(f) != str(ev.get("sha256", "")).lower():
        return "evidence hash mismatch"
    return None
