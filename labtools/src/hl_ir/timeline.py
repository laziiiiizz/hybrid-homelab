"""Build an incident timeline from evidence the lab already produces .

Stages for one membership (member SID in group SID):
  granted    4728/4732/4756 line in the Loki export (TimeCreated, DC clock)
  alerted    UnauthorizedAccessChange firing at the webhook (LNX01 clock)
  decided    REVOKE in the review decisions (by account name; the IGA proof)
  removed    4729/4733/4757 line in the Loki export (DC clock)
  verified   the after-snapshot no longer lists the membership (from `hl_iga proof`)
Times on the DC clock are moved to the LNX01 clock with the bundle's clock offset.
Missing stages are reported as gaps, never filled in.
"""

from __future__ import annotations

import csv
import itertools
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

ADD = {4728: 4729, 4732: 4733, 4756: 4757}
REMOVE = set(ADD.values())
_DATA = re.compile(r"<Data Name='(\w+)'>([^<]*)</Data>")


@dataclass
class Stage:
    name: str
    at: datetime | None
    source: str
    detail: str = ""


@dataclass
class Incident:
    member_sid: str
    group_sid: str
    stages: list[Stage] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)

    def at(self, name: str) -> datetime | None:
        return next((s.at for s in self.stages if s.name == name and s.at), None)

    def durations(self) -> dict[str, float | None]:
        def d(a: str, b: str) -> float | None:
            x, y = self.at(a), self.at(b)
            return (y - x).total_seconds() if x and y else None

        return {
            "time_to_detect_s": d("granted", "alerted"),
            "time_to_decide_s": d("alerted", "decided"),
            "time_to_remove_after_decision_s": d("decided", "removed"),
            "exposure_s": d("granted", "removed"),
        }


def _t(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def _fields(line: dict[str, Any]) -> dict[str, str]:
    return dict(_DATA.findall(str(line.get("event_data", ""))))


def build(
    bundle: Path,
    member_sid: str,
    group_sid: str,
    decided_at: datetime | None = None,
    member_sam: str | None = None,
    verified: bool | None = None,
) -> Incident:
    inc = Incident(member_sid, group_sid)
    offset = _offset(bundle)
    if offset is None:
        inc.gaps.append("no clock offset in the bundle: DC times are not corrected")
    off = timedelta(seconds=offset or 0.0)
    grants, removals = [], []
    for raw in (bundle / "inputs" / "loki-export.jsonl").read_text(encoding="utf-8").splitlines():
        if not raw.strip():
            continue
        row = json.loads(raw)
        line = json.loads(row["line"])
        eid = line.get("event_id")
        f = _fields(line)
        if f.get("MemberSid") != member_sid or f.get("TargetSid") != group_sid:
            continue
        when = _t(line["timeCreated"]) - off
        if eid in ADD:
            grants.append((when, line, f))
        elif eid in REMOVE:
            removals.append((when, line, f))
    if grants:
        when, line, f = min(grants, key=lambda x: x[0])
        inc.stages.append(
            Stage(
                "granted",
                when,
                f"Loki record {line.get('eventRecordID')}",
                f"{f.get('TargetUserName', '?')} by {f.get('SubjectUserName', '?')}",
            )
        )
    else:
        inc.gaps.append("no grant event in the export window")
    alerts = []
    wh = bundle / "inputs" / "webhook-received.jsonl"
    if wh.exists():
        for raw in wh.read_text(encoding="utf-8").splitlines():
            if not raw.strip():
                continue
            rec = json.loads(raw)
            for a in rec["payload"]["alerts"]:
                lab = a["labels"]
                if (
                    a["status"] == "firing"
                    and lab.get("alertname") == "UnauthorizedAccessChange"
                    and lab.get("member_sid") == member_sid
                    and lab.get("target_sid") == group_sid
                ):
                    alerts.append((_t(rec["received_at"]), lab))
    if alerts:
        when, lab = min(alerts, key=lambda x: x[0])
        inc.stages.append(Stage("alerted", when, "webhook", f"verdict {lab.get('verdict', '?')}"))
    else:
        inc.gaps.append("no detection alert reached the webhook")
    if decided_at is not None:
        inc.stages.append(
            Stage(
                "decided", decided_at, "review decisions", f"REVOKE for {member_sam or member_sid}"
            )
        )
    else:
        inc.gaps.append("no REVOKE decision recorded")
    if removals:
        when, line, _ = min(removals, key=lambda x: x[0])
        inc.stages.append(
            Stage("removed", when, f"Loki record {line.get('eventRecordID')}", "membership removed")
        )
    else:
        inc.gaps.append("removal not seen in the logs (no 4729/4733/4757)")
    if verified is True:
        inc.stages.append(
            Stage("verified", None, "hl_iga proof RV-01", "after-snapshot no longer lists it")
        )
    elif verified is False:
        inc.gaps.append("after-snapshot still lists the membership")
    else:
        inc.gaps.append("revocation not verified against a directory snapshot")
    timed = [s for s in inc.stages if s.at]
    for a, b in itertools.pairwise(timed):
        if b.at and a.at and b.at < a.at:
            inc.gaps.append(f"{b.name} is earlier than {a.name}: check clocks or evidence")
    return inc


def _offset(bundle: Path) -> float | None:
    p = bundle / "inputs" / "clock-offsets.csv"
    if not p.exists():
        return None
    rows = [r for r in csv.DictReader(p.open(encoding="utf-8")) if r.get("offset_s")]
    return float(rows[0]["offset_s"]) if len(rows) == 1 else None


def render(inc: Incident, title: str) -> str:
    def fmt(t: datetime | None) -> str:
        return t.strftime("%Y-%m-%d %H:%M:%S UTC") if t else "-"

    lines = [
        f"# Incident timeline: {title}",
        "",
        f"Membership: `{inc.member_sid}` in `{inc.group_sid}` (synthetic). "
        "Times on the LNX01 clock.",
        "",
        "| Stage | Time | Source | Detail |",
        "|---|---|---|---|",
    ]
    for s in inc.stages:
        lines.append(f"| {s.name} | {fmt(s.at)} | {s.source} | {s.detail} |")
    lines += ["", "| Measure | Seconds |", "|---|---|"]
    for k, v in inc.durations().items():
        lines.append(f"| {k} | {'-' if v is None else round(v, 1)} |")
    lines += ["", "## Gaps", ""]
    lines += [f"- {g}" for g in inc.gaps] or ["- none: every stage is evidenced"]
    lines += ["", "ATT&CK: T1098 Account Manipulation.", ""]
    return "\n".join(lines)
