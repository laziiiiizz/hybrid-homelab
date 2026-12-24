"""Validate an hl-rto-drill/1 record and compute RTO.

RTO = checks_passed - destroy_start (HL-10: from destroy to 4 passing membership
checks). A record that is a dry run, failed, timed out or out of order yields no RTO.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

ORDER = [
    "drill_start",
    "destroy_plan_checked",
    "destroy_start",
    "destroy_end",
    "apply_start",
    "apply_end",
    "sync_start",
    "sync_end",
    "checks_passed",
]
CHECK_IDS = ["M1", "M2", "M3", "M4"]


@dataclass
class Result:
    ok: bool
    rto_s: float | None
    problems: list[str] = field(default_factory=list)
    phases_s: dict[str, float] = field(default_factory=dict)

    def summary(self) -> str:
        if self.ok and self.rto_s is not None:
            m, s = divmod(round(self.rto_s), 60)
            return f"RTO {m} min {s} s (from destroy start to all four membership checks passing)"
        return "no RTO: " + "; ".join(self.problems)


def _ts(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value.endswith("Z"):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def validate(rec: dict[str, Any]) -> Result:
    p: list[str] = []
    if rec.get("schema") != "hl-rto-drill/1":
        return Result(False, None, ["not an hl-rto-drill/1 record"])
    if rec.get("mode") != "execute":
        return Result(False, None, ["dry run: nothing was measured"])
    if not str(rec.get("change_approval") or "").startswith("CHG-"):
        p.append("no change approval recorded")
    if rec.get("result") != "PASS":
        p.append(f"drill result is {rec.get('result')!r}, not PASS")

    steps = rec.get("steps") or []
    names = [s.get("name") for s in steps]
    if names != ORDER:
        p.append(f"steps out of order or missing: {names}")
    times: dict[str, datetime] = {}
    prev: datetime | None = None
    for s in steps:
        t = _ts(s.get("at"))
        if t is None:
            p.append(f"step {s.get('name')} has no UTC time")
            continue
        if s.get("ok") is not True:
            p.append(f"step {s.get('name')} did not succeed")
        if prev is not None and t < prev:
            p.append(f"step {s.get('name')} is earlier than the step before it")
        prev = t
        times[str(s.get("name"))] = t

    checks = {c.get("id"): c for c in rec.get("checks") or []}
    if sorted(checks) != CHECK_IDS:
        p.append(f"expected checks {CHECK_IDS}, got {sorted(map(str, checks))}")
    for cid in CHECK_IDS:
        c = checks.get(cid)
        if not c:
            continue
        if c.get("passed") is not True:
            p.append(f"{cid} did not pass: {c.get('last_detail', '')}")
        first = _ts(c.get("first_passed_at"))
        if first is None:
            p.append(f"{cid} has no first pass time")
        elif "sync_end" in times and first < times["sync_end"]:
            p.append(f"{cid} passed before the sync finished")
        elif "checks_passed" in times and first > times["checks_passed"]:
            p.append(f"{cid} first passed after checks_passed")

    planned = rec.get("planned_destroy") or []
    allowed = set(rec.get("allowed_destroy") or [])
    extra = [a for a in planned if a not in allowed]
    if extra:
        p.append(f"destroyed outside the allowed set: {extra}")

    phases: dict[str, float] = {}
    for a, b, label in (
        ("destroy_start", "destroy_end", "destroy"),
        ("apply_start", "apply_end", "rebuild"),
        ("sync_start", "sync_end", "sync"),
        ("sync_end", "checks_passed", "checks"),
    ):
        if a in times and b in times:
            phases[label] = (times[b] - times[a]).total_seconds()
    rto = None
    if not p and "destroy_start" in times and "checks_passed" in times:
        rto = (times["checks_passed"] - times["destroy_start"]).total_seconds()
    return Result(not p and rto is not None, rto, p, phases)


def validate_file(path: Path) -> Result:
    try:
        rec = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        return Result(False, None, [f"cannot read {path}: {exc}"])
    if not isinstance(rec, dict):
        return Result(False, None, ["record is not a JSON object"])
    return validate(rec)
