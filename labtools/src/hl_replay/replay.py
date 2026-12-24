"""HL-01 end-to-end replay: recorded events -> Alloy -> Loki -> ruler -> Alertmanager -> webhook.

The correlator lives in the identity governance lab. Given a checkout of it, the replay runs it
against the stored events. Without one, a contract double checks that each sample verdict's
event really is in Loki, then posts the non-AUTHORIZED ones to Alertmanager the way the
correlator is expected to (docs/detection-contract.md). Run against a freshly started stack.
"""

from __future__ import annotations

import json
import tempfile
import time
from collections import Counter
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from . import http
from .correlator import CorrelatorError, detect
from .events import RecordedEvent, load_events, push_body

TENANT = {"X-Scope-OrgID": "replay"}
EXTRA_STREAM_LABELS = {"job": "replay", "channel": "Security", "computer": "dc01.corp.lab"}


@dataclass
class Endpoints:
    loki: str = "http://127.0.0.1:3100"
    alloy: str = "http://127.0.0.1:3500"
    alloy_ui: str = "http://127.0.0.1:12345"
    alertmanager: str = "http://127.0.0.1:9093"
    webhook: str = "http://127.0.0.1:8080"


@dataclass
class Report:
    checks: list[dict[str, Any]] = field(default_factory=list)

    def add(self, name: str, ok: bool, detail: str = "") -> None:
        self.checks.append({"check": name, "ok": ok, "detail": detail})

    @property
    def ok(self) -> bool:
        return bool(self.checks) and all(c["ok"] for c in self.checks)


def _ns(t: datetime) -> str:
    return str(int(t.timestamp() * 1_000_000_000))


def _received(ep: Endpoints) -> list[dict[str, Any]]:
    out = http.request("GET", f"{ep.webhook}/received")
    return list(out or [])


def _notifications(ep: Endpoints) -> list[dict[str, Any]]:
    """Flatten webhook deliveries to one row per alert per delivery."""
    rows = []
    for rec in _received(ep):
        for alert in rec["payload"]["alerts"]:
            rows.append(
                {
                    "route": rec["route"],
                    "status": alert["status"],
                    "labels": alert["labels"],
                    "received_at": rec["received_at"],
                    "starts_at": alert.get("startsAt"),
                }
            )
    return rows


def _matches(row: dict[str, Any], exp: dict[str, Any]) -> bool:
    if row["route"] != exp["route"] or row["status"] != exp["status"]:
        return False
    if row["labels"].get("alertname") != exp["alertname"]:
        return False
    return all(row["labels"].get(k) == v for k, v in exp["labels"].items())


def _wait_for(ep: Endpoints, exp: dict[str, Any], timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if any(_matches(r, exp) for r in _notifications(ep)):
            return True
        time.sleep(2)
    return False


def _loki_lines(
    ep: Endpoints, start: datetime, end: datetime
) -> list[tuple[dict[str, str], str, str]]:
    out = http.request(
        "GET",
        f"{ep.loki}/loki/api/v1/query_range",
        params={
            "query": '{source="windowsevent"}',
            "start": _ns(start),
            "end": _ns(end),
            "limit": "5000",
            "direction": "forward",
        },
        headers=TENANT,
    )
    rows = []
    for s in out["data"]["result"]:
        for ts, line in s["values"]:
            rows.append((s["stream"], ts, line))
    return rows


def run(
    fixtures: Path, ep: Endpoints, timeout: float = 240.0, correlator: Path | None = None
) -> Report:
    """`correlator` is an identity-governance-lab checkout; without it a double posts verdicts."""
    rep = Report()
    for url in (
        f"{ep.loki}/ready",
        f"{ep.alertmanager}/-/ready",
        f"{ep.webhook}/healthz",
        f"{ep.alloy_ui}/-/ready",
    ):
        http.wait_ready(url)
    rep.add("stack ready", True)

    if _received(ep):
        rep.add("fresh stack", False, "webhook already holds deliveries; restart the stack")
        return rep
    rep.add("fresh stack", True)

    events = load_events(fixtures / "recorded-events.json")
    verdicts = json.loads((fixtures / "verdicts.json").read_text(encoding="utf-8"))["verdicts"]
    expected = json.loads((fixtures / "expected-alerts.json").read_text(encoding="utf-8"))

    # Phase 1: 14 minutes of history that ended 6 minutes ago, pushed through Alloy.
    now = datetime.now(UTC)
    start = now - timedelta(minutes=20)
    http.request(
        "POST", f"{ep.alloy}/loki/api/v1/push", body=push_body(events, start, EXTRA_STREAM_LABELS)
    )
    time.sleep(5)

    lines = _loki_lines(ep, start - timedelta(minutes=1), now)
    label_keys = sorted({k for stream, _, _ in lines for k in stream})
    rep.add(
        "HL-02 only source, event_id, host labels",
        label_keys == expected["loki"]["labels"],
        str(label_keys),
    )
    ids = sorted({stream.get("event_id", "") for stream, _, _ in lines})
    rep.add("HL-02 allowed event IDs stored", ids == expected["loki"]["event_ids"], str(ids))
    seen_records = {json.loads(line).get("eventRecordID") for _, _, line in lines}
    dropped = expected["loki"]["dropped_record_ids"]
    rep.add(
        "HL-02 disallowed and ID-less lines dropped",
        not (seen_records & set(dropped)),
        str(dropped),
    )
    kept = [e for e in events if e.record_id not in dropped]
    rep.add(
        "every allowed line stored once", len(lines) == len(kept), f"{len(lines)} of {len(kept)}"
    )
    ts_ok = _timestamps_match(lines, kept, start)
    rep.add("Loki timestamp is the event's TimeCreated", ts_ok)

    # Phase 2: the ruler sees 6 minutes of silence.
    lost = next(
        n
        for n in expected["notifications"]
        if n["status"] == "firing" and n["route"] == "collection"
    )
    rep.add("HL-03 collection loss reaches the webhook", _wait_for(ep, lost, timeout))
    rep.add(
        "per-host alert inhibited, not delivered",
        _inhibited(ep, "WindowsEventHostSilent", timeout=60),
    )

    # Phase 3: the real correlator judges the stored events, or a double posts the known answers.
    if correlator:
        _run_correlator(ep, correlator, fixtures, verdicts, start, rep)
    else:
        posted = _post_verdicts(ep, verdicts, kept, lines, start, rep)
        rep.add(
            "AUTHORIZED verdicts post nothing",
            posted == sum(v["verdict"] != "AUTHORIZED" for v in verdicts),
        )
    for exp in (n for n in expected["notifications"] if n["route"] == "detections"):
        rep.add(f"verdict {exp['labels']['verdict']} reaches the webhook", _wait_for(ep, exp, 60))

    # Phase 4: collection resumes; the alert must resolve.
    beat = RecordedEvent(
        offset_s=0, event_id=4768, record_id=9001, data={"TargetUserName": "user00"}
    )
    http.request(
        "POST",
        f"{ep.alloy}/loki/api/v1/push",
        body=push_body([beat], datetime.now(UTC), EXTRA_STREAM_LABELS),
    )
    resolved = next(n for n in expected["notifications"] if n["status"] == "resolved")
    rep.add("collection loss resolves when events return", _wait_for(ep, resolved, timeout))

    # Final: exactly the expected deliveries, nothing else.
    rows = _notifications(ep)
    unexpected = [r for r in rows if not any(_matches(r, e) for e in expected["notifications"])]
    never = [r for r in rows if r["labels"].get("alertname") in expected["never"]]
    rep.add(
        "no unexpected deliveries",
        not unexpected and not never,
        json.dumps(unexpected + never)[:500],
    )
    return rep


def _timestamps_match(
    lines: list[tuple[dict[str, str], str, str]], kept: list[RecordedEvent], start: datetime
) -> bool:
    by_rec = {json.loads(line)["eventRecordID"]: int(ts) for _, ts, line in lines}
    for e in kept:
        want = int(e.timestamp(start).timestamp() * 1_000_000_000)
        got = by_rec.get(e.record_id)
        # microsecond precision in TimeCreated
        if got is None or abs(got - want) > 1_000:
            return False
    return True


def _inhibited(ep: Endpoints, alertname: str, timeout: float) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        alerts = http.request("GET", f"{ep.alertmanager}/api/v2/alerts") or []
        for a in alerts:
            if a["labels"].get("alertname") == alertname:
                return bool(a["status"].get("inhibitedBy")) and a["status"]["state"] == "suppressed"
        time.sleep(2)
    return False


def audit_export(fixture: dict[str, Any], start: datetime, end: datetime) -> dict[str, Any]:
    """The fixture's audit records with real times, in the shape the identity lab exports."""
    records = []
    for raw in fixture["records"]:
        if raw.get("synthetic") is not True:
            raise ValueError("every audit record must carry synthetic: true")
        record = {k: v for k, v in raw.items() if k not in ("offset_s", "synthetic", "note")}
        record["event_time"] = (start + timedelta(seconds=raw["offset_s"])).isoformat()
        records.append({"source_kind": "midpoint", "actor": "administrator", **record})
    # The correlator looks back a day and distrusts an export that covers less
    window = {"from": (start - timedelta(days=2)).isoformat(), "to": end.isoformat()}
    return {"window": window, "records": records, "rejected": [], "skipped": 0}


def _run_correlator(
    ep: Endpoints,
    root: Path,
    fixtures: Path,
    verdicts: list[dict[str, Any]],
    start: datetime,
    rep: Report,
) -> None:
    fixture = json.loads((fixtures / "midpoint-audit.json").read_text(encoding="utf-8"))
    body = audit_export(fixture, start, datetime.now(UTC))
    urls = (ep.loki, ep.alertmanager)
    with tempfile.TemporaryDirectory() as tmp:
        try:
            counts = detect(root, urls, body, fixture["service_account"], Path(tmp))
        except CorrelatorError as exc:
            rep.add("correlator run completes", False, str(exc))
            return
    rep.add("correlator run completes", True)
    want = Counter(v["verdict"] for v in verdicts)
    got = {k: v for k, v in counts.items() if k.isupper() and v}
    rep.add("correlator reaches the expected verdicts", got == dict(want), json.dumps(counts))


def _post_verdicts(
    ep: Endpoints,
    verdicts: list[dict[str, Any]],
    kept: list[RecordedEvent],
    lines: list[tuple[dict[str, str], str, str]],
    start: datetime,
    rep: Report,
) -> int:
    in_loki = {json.loads(line)["eventRecordID"]: stream for stream, _, line in lines}
    events = {e.record_id: e for e in kept}
    posted = 0
    for v in verdicts:
        rec = v["record_id"]
        found = rec in in_loki and rec in events
        rep.add(f"verdict event {rec} is in Loki", found)
        if not found or v["verdict"] == "AUTHORIZED":
            continue
        e = events[rec]
        labels = {
            "alertname": "UnauthorizedAccessChange",
            "verdict": v["verdict"],
            "severity": "critical",
            "host": in_loki[rec]["host"],
            "event_id": str(e.event_id),
            "event_record_id": str(rec),
            "target_sid": e.data["TargetSid"],
            "member_sid": e.data["MemberSid"],
        }
        alert = {
            "labels": labels,
            "annotations": {
                "summary": (
                    f"{e.data['TargetUserName']} membership change without a matching approval"
                ),
                "runbook": "runbooks/unauthorized-access-change.md",
            },
            "startsAt": e.timestamp(start).isoformat().replace("+00:00", "Z"),
        }
        http.request("POST", f"{ep.alertmanager}/api/v2/alerts", body=[alert])
        posted += 1
    return posted
