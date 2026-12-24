"""A live drill record built from the operator's list and the domain controller's log."""

from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

import pytest

from hl_drill import cli
from hl_drill.live import build_record
from hl_evidence import dc_log

NS = "http://schemas.microsoft.com/win/2004/08/events/event"
APPROVE, ANA, BEN = "S-1-5-21-1-2-3-1202", "S-1-5-21-1-2-3-2001", "S-1-5-21-1-2-3-2002"
MIDPOINT, ADMIN = "S-1-5-21-1-2-3-1302", "S-1-5-21-1-2-3-500"
SIDS = [
    {"Kind": "group", "Name": "Payments-Approve", "SID": APPROVE},
    {"Kind": "user", "Name": "ana", "SID": ANA},
    {"Kind": "user", "Name": "ben", "SID": BEN},
]


def _event(record: int, event_id: int, minute: int, member: str, actor: str) -> str:
    data = {"MemberSid": member, "TargetSid": APPROVE, "SubjectUserSid": actor}
    fields = "".join(f"<Data Name='{k}'>{v}</Data>" for k, v in data.items())
    return (
        f"<Event xmlns='{NS}'><System><EventID>{event_id}</EventID>"
        f"<TimeCreated SystemTime='2027-01-24T14:{minute:02}:00.1234567Z'/>"
        f"<EventRecordID>{record}</EventRecordID></System><EventData>{fields}</EventData></Event>"
    )


def _log(*events: str) -> str:
    return f"<Events>{''.join(events)}</Events>"


LOG = _log(
    _event(81_001, 4728, 1, ANA, MIDPOINT),
    _event(81_007, 4768, 2, "", ""),
    _event(81_009, 4728, 3, BEN, ADMIN),
    _event(81_015, 4729, 5, BEN, ADMIN),
)


def _row(cid: str, kind: str, action: str, member: str) -> dict[str, str]:
    return {
        "change_id": cid,
        "kind": kind,
        "action": action,
        "group": "Payments-Approve",
        "member": member,
    }


CHANGES = [
    _row("L01", "authorized", "add", "ana"),
    _row("L02", "unauthorized", "add", "Ben"),
    _row("L03", "unauthorized", "remove", "ben"),
]


def _build(changes: list[dict[str, str]], log: str = LOG) -> dict[str, Any]:
    return build_record("live-1", changes, SIDS, dc_log.read(log), "2027-01-24T14:10:00Z")


def test_each_change_takes_its_time_and_record_number_from_the_log() -> None:
    record = _build(CHANGES)
    assert (record["live"], record["synthetic"]) == (True, False)
    fields = ("change_id", "record_id", "event_id", "actor_sid")
    assert [tuple(c[f] for f in fields) for c in record["changes"]] == [
        ("L01", 81_001, 4728, MIDPOINT),
        ("L02", 81_009, 4728, ADMIN),
        ("L03", 81_015, 4729, ADMIN),
    ]
    assert record["changes"][1]["time_created"] == "2027-01-24T14:03:00.123456Z"


def test_a_repeated_change_is_matched_in_log_order() -> None:
    log = _log(
        _event(5, 4728, 1, BEN, ADMIN),
        _event(6, 4729, 2, BEN, ADMIN),
        _event(7, 4728, 3, BEN, ADMIN),
    )
    steps = [("A", "add"), ("B", "remove"), ("C", "add")]
    record = _build([_row(cid, "unauthorized", action, "ben") for cid, action in steps], log)
    assert [c["record_id"] for c in record["changes"]] == [5, 6, 7]


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        (CHANGES[:2], r"not in the list: records \[81015\]"),
        ([*CHANGES, _row("L04", "unauthorized", "remove", "ana")], "L04 is not in the domain"),
        ([*CHANGES, _row("L04", "unauthorized", "add", "ana")], "approved and as not approved"),
        ([*CHANGES, CHANGES[0]], "L01 is listed twice"),
        ([_row("L01", "authorized", "add", "cara")], "L01: no SID for cara"),
        ([_row("L01", "approved", "add", "ana")], "unknown kind or action"),
    ],
)
def test_a_list_that_does_not_fit_the_log_is_refused(
    changes: list[dict[str, str]], reason: str
) -> None:
    with pytest.raises(ValueError, match=reason):
        _build(changes)


def _csv(path: Path, rows: list[dict[str, str]]) -> str:
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    return str(path)


def _alert(name: str, record: int, at: str) -> dict[str, Any]:
    labels = {"alertname": name, "event_record_id": str(record)}
    return {"received_at": at, "payload": {"alerts": [{"status": "firing", "labels": labels}]}}


def test_the_record_command_writes_what_score_reads(tmp_path: Path) -> None:
    (tmp_path / "security.xml").write_text(LOG, encoding="utf-8")
    record = tmp_path / "drill-record.json"
    args = ["record", "--drill-id", "live-1", "--dc-log", str(tmp_path / "security.xml")]
    args += ["--changes", _csv(tmp_path / "changes.csv", CHANGES)]
    args += ["--sids", _csv(tmp_path / "sids.csv", SIDS)]
    args += ["--collection-stop", "2027-01-24T14:10:00Z", "--out", str(record)]
    assert cli.main(args) == 0
    assert cli.main(args) == 2, "an existing record is never overwritten"

    deliveries = [
        _alert("UnauthorizedAccessChange", 81_009, "2027-01-24T14:03:40Z"),
        _alert("UnauthorizedAccessChange", 81_015, "2027-01-24T14:05:40Z"),
        _alert("WindowsEventCollectionLost", 0, "2027-01-24T14:15:30Z"),
    ]
    received = tmp_path / "received.jsonl"
    received.write_text("".join(json.dumps(d) + "\n" for d in deliveries), encoding="utf-8")
    score = ["score", "--live", "--record", str(record), "--offset-s", "0", "--deliveries"]
    assert cli.main([*score, str(received)]) == 0
    del deliveries[1]
    received.write_text("".join(json.dumps(d) + "\n" for d in deliveries), encoding="utf-8")
    assert cli.main([*score, str(received)]) == 1, "a missed change must fail the drill"
