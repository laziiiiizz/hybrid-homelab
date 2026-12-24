"""Compare the domain controller's own Security log with what reached Loki.

Alloy drops event types it does not need, so a gap in record numbers inside Loki proves nothing.
The log exported on the domain controller (ad/Export-LabSecurityLog.ps1) is the full list.
"""

from __future__ import annotations

import json
import xml.etree.ElementTree as ET
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

# The event IDs monitoring/alloy/hl_pipeline.alloy lets through; a test keeps the two equal
SHIPPED = frozenset(
    {4624, 4625, 4740, 4768, 4771, 4776, 4720, 4722, 4725, 4726, 4728, 4729, 4732, 4733}
    | {4756, 4757, 4719, 1102}
)
_NS = "{http://schemas.microsoft.com/win/2004/08/events/event}"


@dataclass(frozen=True)
class DcEvent:
    record_id: int
    event_id: int
    time: datetime
    data: dict[str, str] = field(default_factory=dict, compare=False)


def _text(system: ET.Element, name: str) -> str:
    node = system.find(_NS + name)
    if node is None or not node.text:
        raise ValueError(f"event without {name}")
    return node.text


def _time(text: str) -> datetime:
    # Windows writes seven decimals; Python keeps six
    head, _, frac = text.removesuffix("Z").partition(".")
    return datetime.fromisoformat(f"{head}.{frac[:6]:0<6}+00:00")


def read(xml: str) -> list[DcEvent]:
    if "<!DOCTYPE" in xml or "<!ENTITY" in xml:
        raise ValueError("the log export holds a document type definition")
    try:
        root = ET.fromstring(xml)  # noqa: S314 - entity definitions are refused above
    except ET.ParseError as exc:
        raise ValueError(f"the log export is not valid XML: {exc}") from None
    out = []
    for event in root.iter(_NS + "Event"):
        system = event.find(_NS + "System")
        created = system.find(_NS + "TimeCreated") if system is not None else None
        if system is None or created is None:
            raise ValueError("event without System or TimeCreated")
        out.append(
            DcEvent(
                record_id=int(_text(system, "EventRecordID")),
                event_id=int(_text(system, "EventID")),
                time=_time(created.attrib["SystemTime"]),
                data={d.get("Name", ""): d.text or "" for d in event.iter(_NS + "Data")},
            )
        )
    return out


def compare(
    events: list[DcEvent], loki: list[dict[str, Any]], start: datetime, end: datetime
) -> dict[str, Any]:
    """Which events of the window are missing from Loki, stored twice, or unknown to the log."""
    expected = {e.record_id: e for e in events if e.event_id in SHIPPED and start <= e.time <= end}
    stored = Counter(int(json.loads(r["line"])["eventRecordID"]) for r in loki)
    known = {e.record_id for e in events}
    missing = sorted(set(expected) - set(stored))
    return {
        "expected": len(expected),
        "missing": [{"record_id": i, "event_id": expected[i].event_id} for i in missing],
        "stored_twice": sorted(i for i, n in stored.items() if n > 1),
        "not_in_dc_log": sorted(set(stored) - known),
    }
