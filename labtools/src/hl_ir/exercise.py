"""Synthetic incident exercise: an unauthorized Domain Admins grant, its alert, review and removal.

Writes an hl_evidence bundle (SHA256SUMS included) plus incident.json describing what an analyst
is told. Variants plant the gaps an investigation must find.
"""

from __future__ import annotations

import csv
import io
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from hl_evidence import bundle

DOMAIN = "S-1-5-21-1000000001-2000000002-3000000003"
MEMBER = f"{DOMAIN}-1142"
GROUP = f"{DOMAIN}-512"
VARIANTS = ("complete", "no-removal", "no-alert", "skewed-clock")


def _iso(t: datetime) -> str:
    return t.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _line(eid: int, rec: int, when: datetime, data: dict[str, str]) -> dict[str, Any]:
    line = {
        "event_id": eid,
        "eventRecordID": rec,
        "timeCreated": _iso(when),
        "computer": "dc01.corp.lab",
        "synthetic": True,
        "event_data": "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in sorted(data.items())),
    }
    return {
        "labels": {"event_id": str(eid), "host": "dc01", "source": "windowsevent"},
        "line": json.dumps(line),
        "ts": str(int(when.timestamp() * 1e9)),
    }


def make(out: Path, variant: str, start: datetime) -> dict[str, Any]:
    if variant not in VARIANTS:
        raise ValueError(f"variant must be one of {VARIANTS}")
    if out.exists():
        raise FileExistsError(out)
    (out / "inputs").mkdir(parents=True)
    offset = 1.5  # DC clock 1.5 s ahead of LNX01
    grant_dc = start
    rows = []
    for i in range(0, 3600, 60):  # routine traffic
        rows.append(
            _line(
                4768,
                6000 + i // 60,
                start - timedelta(minutes=5) + timedelta(seconds=i),
                {"TargetUserName": "user01"},
            )
        )
    who = {
        "MemberSid": MEMBER,
        "TargetSid": GROUP,
        "TargetUserName": "Domain Admins",
        "SubjectUserName": "lab.admin",
        "MemberName": "CN=E1042,OU=Finance,OU=Users,OU=Corp,DC=corp,DC=lab",
    }
    rows.append(_line(4728, 7001, grant_dc, who))
    if variant != "no-removal":
        rows.append(
            _line(
                4729,
                7002,
                grant_dc + timedelta(minutes=41),
                {**who, "SubjectUserName": "svc-midpoint"},
            )
        )
    rows.sort(key=lambda r: int(r["ts"]))
    (out / "inputs" / "loki-export.jsonl").write_text(
        "".join(json.dumps(r, sort_keys=True) + "\n" for r in rows), encoding="utf-8"
    )
    deliveries = []
    if variant != "no-alert":
        alert_local = grant_dc - timedelta(seconds=offset) + timedelta(seconds=64)
        deliveries.append(
            {
                "received_at": _iso(alert_local),
                "route": "detections",
                "payload": {
                    "alerts": [
                        {
                            "status": "firing",
                            "labels": {
                                "alertname": "UnauthorizedAccessChange",
                                "verdict": "UNAUTHORIZED_ACTOR",
                                "member_sid": MEMBER,
                                "target_sid": GROUP,
                                "event_record_id": "7001",
                            },
                        }
                    ]
                },
            }
        )
    (out / "inputs" / "webhook-received.jsonl").write_text(
        "".join(json.dumps(d, sort_keys=True) + "\n" for d in deliveries), encoding="utf-8"
    )
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["peer", "measured_at_utc", "offset_s", "delay_s", "samples", "error"])
    # a skewed clock: the offset recorded is wrong by 120 s, so the alert seems to precede the grant
    w.writerow(
        [
            "dc01:123",
            _iso(start),
            f"{offset - (120 if variant == 'skewed-clock' else 0):.6f}",
            "0.001",
            5,
            "",
        ]
    )
    (out / "inputs" / "clock-offsets.csv").write_text(buf.getvalue(), encoding="utf-8")
    (out / "scope.json").write_text(
        json.dumps({"drill_id": f"ir-exercise-{variant}", "synthetic_only": True}) + "\n",
        encoding="utf-8",
    )
    (out / "report.md").write_text(f"# Synthetic incident exercise ({variant})\n", encoding="utf-8")
    bundle.write_sums(out)
    incident = {
        "variant": variant,
        "member_sid": MEMBER,
        "member_sam": "E1042",
        "group_sid": GROUP,
        "decided_at": _iso(grant_dc - timedelta(seconds=offset) + timedelta(minutes=30)),
        "verified": variant != "no-removal",
        "synthetic": True,
    }
    (out.parent / f"{out.name}.incident.json").write_text(
        json.dumps(incident, indent=1) + "\n", encoding="utf-8"
    )
    return incident
