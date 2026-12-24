"""The domain controller's log against Loki: lost, repeated and unknown events."""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from hl_evidence import bundle, cli, collect, dc_log

START = datetime(2027, 1, 24, 14, 0, tzinfo=UTC)
END = START + timedelta(hours=1)
NS = "http://schemas.microsoft.com/win/2004/08/events/event"


def _xml(*events: tuple[int, int, str]) -> str:
    body = "".join(
        f"<Event xmlns='{NS}'><System><EventID>{event_id}</EventID>"
        f"<TimeCreated SystemTime='{time}'/><EventRecordID>{record}</EventRecordID>"
        "</System></Event>"
        for record, event_id, time in events
    )
    return f"<Events>{body}</Events>"


def _loki(*records: int) -> list[dict[str, Any]]:
    return [{"ts": str(i), "labels": {}, "line": json.dumps({"eventRecordID": i})} for i in records]


LOG = _xml(
    (1, 4728, "2027-01-24T13:59:59.9999999Z"),
    (2, 4728, "2027-01-24T14:00:00.0000000Z"),
    (3, 4799, "2027-01-24T14:10:00.1234567Z"),
    (4, 4729, "2027-01-24T14:20:00.5Z"),
    (5, 4768, "2027-01-24T14:30:00Z"),
)


def test_only_shipped_events_inside_the_window_are_expected() -> None:
    out = dc_log.compare(dc_log.read(LOG), _loki(2, 4, 5), START, END)
    assert out == {"expected": 3, "missing": [], "stored_twice": [], "not_in_dc_log": []}


def test_lost_repeated_and_unknown_events_are_named() -> None:
    out = dc_log.compare(dc_log.read(LOG), _loki(2, 2, 5, 99), START, END)
    assert out["missing"] == [{"record_id": 4, "event_id": 4729}]
    assert out["stored_twice"] == [2]
    assert out["not_in_dc_log"] == [99]


def test_windows_seven_decimals_are_read_as_utc() -> None:
    assert dc_log.read(LOG)[2].time == datetime(2027, 1, 24, 14, 10, 0, 123456, tzinfo=UTC)


@pytest.mark.parametrize(
    ("xml", "reason"),
    [
        ("<!DOCTYPE x [<!ENTITY a 'b'>]><Events/>", "document type"),
        ("<Events><Event>", "not valid XML"),
        (f"<Events><Event xmlns='{NS}'/></Events>", "without System"),
        (LOG.replace("<EventRecordID>4</EventRecordID>", ""), "without EventRecordID"),
    ],
)
def test_a_log_that_cannot_be_trusted_is_refused(xml: str, reason: str) -> None:
    with pytest.raises(ValueError, match=reason):
        dc_log.read(xml)


def test_the_event_list_equals_what_alloy_ships() -> None:
    repo = Path(__file__).resolve().parents[2]
    text = (repo / "monitoring/alloy/hl_pipeline.alloy").read_text(encoding="utf-8")
    found = re.search(r"\^\(([0-9|]+)\)\$", text)
    assert found is not None
    assert {int(i) for i in found[1].split("|")} == dc_log.SHIPPED


def test_the_bundle_holds_the_log_and_the_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(collect, "export_loki", lambda *_: _loki(2, 5))
    log = tmp_path / "security.xml"
    log.write_text(LOG.replace("</Events>", "<!-- 8.8.8.8 --></Events>"), encoding="utf-8")
    out = tmp_path / "bundle"
    args = ["collect", "--out", str(out), "--drill-id", "d1", "--dc-log", str(log)]
    assert (
        cli.main([*args, "--start", "2027-01-24T14:00:00Z", "--end", "2027-01-24T15:00:00Z"]) == 0
    )
    scope = json.loads((out / "scope.json").read_text(encoding="utf-8"))
    assert scope["dc_log"]["missing"] == [{"record_id": 4, "event_id": 4729}]
    assert "1 are missing" in (out / "report.md").read_text(encoding="utf-8")
    assert "8.8.8.8" not in (out / "inputs/dc-security-log.xml").read_text(encoding="utf-8")
    assert bundle.verify(out) == []
