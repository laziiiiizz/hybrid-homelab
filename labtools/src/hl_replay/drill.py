"""Offline rehearsal of the HL-07 drill on the replay stack (not a live measurement).

Pushes the plan's group changes through Alloy with heartbeat traffic, then stops all traffic and
waits for the real Loki ruler and Alertmanager to report collection loss. Writes a drill record and
the deliveries so `hl_drill score` can score it.

With a checkout of the identity lab, its correlator decides which changes are unapproved. Half of
the unapproved changes come from another account and half from the midPoint account with no audit
record; the second kind is only certain once the matching window has closed. Without a checkout, a
contract double posts the known answers and correlation is not under test.
"""

from __future__ import annotations

import json
import tempfile
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from . import http
from .correlator import detect
from .events import DOMAIN_SID, RecordedEvent, push_body
from .replay import EXTRA_STREAM_LABELS, Endpoints

SERVICE_ACCOUNT = f"{DOMAIN_SID}-1302"
OTHER_ACCOUNT = f"{DOMAIN_SID}-1999"
REMOVALS = frozenset({4729, 4733, 4757})
# The correlator's 120 s window plus time for its last runs
SETTLE_S = 150.0


def _iso(t: datetime) -> str:
    return t.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _beat(ep: Endpoints, record_id: int, *events: RecordedEvent) -> datetime:
    now = datetime.now(UTC)
    beat = RecordedEvent(
        offset_s=0, event_id=4768, record_id=record_id, data={"TargetUserName": "user00"}
    )
    body = push_body([beat, *events], now, EXTRA_STREAM_LABELS)
    http.request("POST", f"{ep.alloy}/loki/api/v1/push", body=body)
    return now


def _warm_up(ep: Endpoints) -> None:
    """An empty stack starts in collection loss; clear it so the silence test times a new alert."""
    deadline = time.monotonic() + 180
    record_id = 9000
    while True:
        record_id += 1
        _beat(ep, record_id)
        active = http.request("GET", f"{ep.alertmanager}/api/v2/alerts") or []
        if not any(a["labels"].get("alertname") == "WindowsEventCollectionLost" for a in active):
            return
        if time.monotonic() > deadline:
            raise RuntimeError("startup collection-loss alert did not clear within 3 minutes")
        time.sleep(5)


def _post_answer(ep: Endpoints, change: dict[str, Any], at: datetime) -> None:
    labels = {
        "alertname": "UnauthorizedAccessChange",
        "verdict": "UNAUTHORIZED_ACTOR",
        "severity": "critical",
        "host": "dc01",
        "event_id": str(change["event_id"]),
        "event_record_id": str(change["record_id"]),
        "target_sid": change["target_sid"],
        "member_sid": change["member_sid"],
    }
    annotations = {
        "summary": f"{change['group_name']} change without approval (drill double)",
        "runbook": "runbooks/unauthorized-access-change.md",
    }
    alert = {"labels": labels, "annotations": annotations, "startsAt": _iso(at)}
    http.request("POST", f"{ep.alertmanager}/api/v2/alerts", body=[alert])


def actors(changes: list[dict[str, Any]]) -> dict[str, str]:
    """change_id -> account SID: midPoint for approved changes and every other unapproved one."""
    out, by_other = {}, False
    for c in changes:
        account = SERVICE_ACCOUNT
        if c["kind"] == "unauthorized":
            by_other = not by_other
            account = OTHER_ACCOUNT if by_other else SERVICE_ACCOUNT
        out[c["change_id"]] = account
    return out


def audit_record(change: dict[str, Any], at: datetime) -> dict[str, Any]:
    return {
        "source_kind": "midpoint",
        "source_id": f"syn-audit-{change['record_id']}",
        "event_time": _iso(at),
        "action": "remove" if change["event_id"] in REMOVALS else "add",
        "group": change["target_sid"],
        "member": change["member_sid"],
        "actor": "administrator",
        "decision_ref": f"SYN-DEC-{change['record_id']}",
    }


class _Correlator:
    """Feeds the identity lab's correlator an audit export that grows with the drill."""

    def __init__(self, root: Path, ep: Endpoints, work: Path) -> None:
        self._root, self._urls, self._work = root, (ep.loki, ep.alertmanager), work
        self._from = datetime.now(UTC) - timedelta(days=2)
        self._authorized = 0
        self.records: list[dict[str, Any]] = []
        self.verdicts: dict[str, int] = {}

    def run(self) -> None:
        window = {"from": _iso(self._from), "to": _iso(datetime.now(UTC))}
        audit = {"window": window, "records": self.records, "rejected": [], "skipped": 0}
        counts = detect(self._root, self._urls, audit, SERVICE_ACCOUNT, self._work)
        # An approved change is counted once; every other verdict is counted again on each run
        self._authorized += counts["AUTHORIZED"]
        self.verdicts = {k: n for k, n in counts.items() if k.isupper()}
        self.verdicts["AUTHORIZED"] = self._authorized


def _changes(
    plan: dict[str, Any], ep: Endpoints, spacing_s: float, correlator: _Correlator | None
) -> list[dict[str, Any]]:
    done = []
    who = actors(plan["changes"])
    record_id = 9100
    for c in plan["changes"]:
        data = {
            "TargetUserName": c["group_name"],
            "TargetSid": c["target_sid"],
            "MemberSid": c["member_sid"],
            "SubjectUserName": "drill.operator",
            "SubjectUserSid": who[c["change_id"]],
        }
        event = RecordedEvent(
            offset_s=0, event_id=c["event_id"], record_id=c["record_id"], data=data
        )
        record_id += 1
        at = _beat(ep, record_id, event)
        done.append(dict(c, time_created=_iso(at)))
        if correlator:
            if c["kind"] == "authorized":
                correlator.records.append(audit_record(c, at))
            correlator.run()
        elif c["kind"] == "unauthorized":
            _post_answer(ep, c, at)
        time.sleep(spacing_s)
    if correlator:
        deadline = time.monotonic() + SETTLE_S
        while time.monotonic() < deadline:
            record_id += 1
            _beat(ep, record_id)
            correlator.run()
            time.sleep(5)
    return done


def _wait_for_loss(ep: Endpoints, since: str, timeout_s: float) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        got = http.request("GET", f"{ep.webhook}/received") or []
        if any(
            a["labels"].get("alertname") == "WindowsEventCollectionLost"
            and a["status"] == "firing"
            and r["received_at"] >= since
            for r in got
            for a in r["payload"]["alerts"]
        ):
            return
        time.sleep(5)


def run(
    plan: dict[str, Any],
    ep: Endpoints,
    out: Path,
    spacing_s: float = 2.0,
    collection_loss: bool = True,
    timeout_s: float = 600.0,
    correlator: Path | None = None,
) -> dict[str, Any]:
    for url in (
        f"{ep.loki}/ready",
        f"{ep.alertmanager}/-/ready",
        f"{ep.webhook}/healthz",
        f"{ep.alloy_ui}/-/ready",
    ):
        http.wait_ready(url)
    if http.request("GET", f"{ep.webhook}/received"):
        raise RuntimeError("webhook already holds deliveries; restart the stack")
    _warm_up(ep)
    with tempfile.TemporaryDirectory() as work:
        judge = _Correlator(correlator, ep, Path(work)) if correlator else None
        changes = _changes(plan, ep, spacing_s, judge)
    record: dict[str, Any] = {
        "schema": "hl-drill-record/1",
        "drill_id": f"offline-{datetime.now(UTC):%Y%m%dT%H%MZ}",
        "synthetic": True,
        "live": False,
        "judged_by": "correlator" if judge else "contract double",
        "changes": changes,
        "collection_loss_window_s": plan["collection_loss_test"]["expect_alert_within_s"],
    }
    if judge:
        record["verdicts"] = judge.verdicts
    if collection_loss:
        record["collection_loss_stop_at"] = _iso(datetime.now(UTC))
        _wait_for_loss(ep, record["collection_loss_stop_at"], timeout_s)
    time.sleep(15)  # let the last detection notifications land
    received = http.request("GET", f"{ep.webhook}/received") or []
    out.mkdir(parents=True, exist_ok=True)
    (out / "drill-record.json").write_text(json.dumps(record, indent=1) + "\n", encoding="utf-8")
    (out / "received.jsonl").write_text(
        "".join(json.dumps(r, sort_keys=True) + "\n" for r in received), encoding="utf-8"
    )
    return record
