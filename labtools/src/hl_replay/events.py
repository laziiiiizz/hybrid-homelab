"""Build recorded synthetic Windows Security events in the shape loki.source.windowsevent ships.

The line shape (JSON keys event_id, timeCreated, eventRecordID, event_data, ...) follows the
Promtail/Alloy windows target as far as we know. Grafana does not document it, so it is
UNVERIFIED until one sanitized line from DC01 is compared.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

PROVIDER = "Microsoft-Windows-Security-Auditing"
DOMAIN_SID = "S-1-5-21-1000000001-2000000002-3000000003"  # synthetic
TASKS = {
    4624: "Logon",
    4768: "Kerberos Authentication Service",
    4728: "Security Group Management",
    4729: "Security Group Management",
    4732: "Security Group Management",
    4733: "Security Group Management",
    4756: "Security Group Management",
    4757: "Security Group Management",
}


@dataclass(frozen=True)
class RecordedEvent:
    """One recorded event: an offset from replay start plus the windowsevent fields."""

    offset_s: int
    event_id: int | None
    record_id: int
    data: dict[str, str] = field(default_factory=dict)
    computer: str = "dc01.corp.lab"
    note: str = ""

    def line(self, start: datetime) -> dict[str, Any]:
        ts = (start + timedelta(seconds=self.offset_s)).astimezone(UTC)
        out: dict[str, Any] = {
            "source": PROVIDER,
            "channel": "Security",
            "computer": self.computer,
            "timeCreated": ts.strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "eventRecordID": self.record_id,
            "keywords": "Audit Success",
            "synthetic": True,
        }
        if self.event_id is not None:
            out["event_id"] = self.event_id
            out["taskText"] = TASKS.get(self.event_id, "")
        if self.data:
            out["event_data"] = "".join(
                f"<Data Name='{k}'>{v}</Data>" for k, v in sorted(self.data.items())
            )
        return out

    def timestamp(self, start: datetime) -> datetime:
        return start + timedelta(seconds=self.offset_s)


def load_events(path: Path) -> list[RecordedEvent]:
    items = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(items, list):
        raise ValueError(f"{path}: expected a list")
    out = []
    for raw in items:
        if raw.get("synthetic") is not True:
            raise ValueError(f"{path}: every recorded event must carry synthetic: true")
        out.append(
            RecordedEvent(
                offset_s=int(raw["offset_s"]),
                event_id=raw.get("event_id"),
                record_id=int(raw["record_id"]),
                data={str(k): str(v) for k, v in raw.get("data", {}).items()},
                computer=str(raw.get("computer", "dc01.corp.lab")),
                note=str(raw.get("note", "")),
            )
        )
    return out


def push_body(
    events: list[RecordedEvent], start: datetime, stream: dict[str, str]
) -> dict[str, Any]:
    values = [
        [str(int(e.timestamp(start).timestamp() * 1_000_000_000)), json.dumps(e.line(start))]
        for e in sorted(events, key=lambda x: x.offset_s)
    ]
    return {"streams": [{"stream": stream, "values": values}]}
