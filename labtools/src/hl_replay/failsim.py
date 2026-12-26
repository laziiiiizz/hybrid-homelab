"""Monitoring failure simulations on the replay stack (synthetic, offline).

F1 webhook receiver down while a verdict arrives: Alertmanager must retry and deliver later.
F2 Alertmanager down while a correlator posts and while a new collection-loss alert starts: the
   post fails and is lost (the correlator must retry); the ruler re-sends once Alertmanager is back.
F2b A collection-loss alert clears and starts again while Alertmanager is down. The resolve
   never reaches the webhook and Alertmanager's saved notification log
   treats the new alert as already sent, so it is re-sent only after repeat_interval.
F3 Loki restarted: stored lines survive (WAL), the ruler resumes, the rest of the stack stays up.
F4 Loki down for longer than Alloy's default ten retries: Alloy must keep the event and deliver it
   once Loki is back.
Each scenario records what happened and how long recovery took; nothing is assumed.
"""

from __future__ import annotations

import json
import subprocess
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import http
from .events import RecordedEvent, push_body
from .replay import EXTRA_STREAM_LABELS, Endpoints


@dataclass
class Result:
    scenario: str
    ok: bool
    observations: dict[str, Any] = field(default_factory=dict)


class Compose:
    def __init__(self, file: Path) -> None:
        self.file = file

    def __call__(self, *args: str) -> None:
        subprocess.run(  # noqa: S603
            ["docker", "compose", "-f", str(self.file), *args],  # noqa: S607
            check=True,
            capture_output=True,
            timeout=300,
        )


def _iso(t: datetime) -> str:
    return t.astimezone(UTC).isoformat().replace("+00:00", "Z")


def _received(ep: Endpoints) -> list[dict[str, Any]]:
    return list(http.request("GET", f"{ep.webhook}/received") or [])


def _wait_delivery(
    ep: Endpoints,
    alertname: str | set[str],
    since: str,
    key: tuple[str, str] | None,
    timeout: float,
) -> str | None:
    names = {alertname} if isinstance(alertname, str) else alertname
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            for r in _received(ep):
                if r["received_at"] < since:
                    continue
                for a in r["payload"]["alerts"]:
                    lab = a["labels"]
                    if (
                        lab.get("alertname") in names
                        and a["status"] == "firing"
                        and (key is None or lab.get(key[0]) == key[1])
                    ):
                        return f"{r['received_at']} {lab.get('alertname')}"
        except http.HttpError:
            pass
        time.sleep(2)
    return None


def _verdict(rec: str) -> list[dict[str, Any]]:
    return [
        {
            "labels": {
                "alertname": "UnauthorizedAccessChange",
                "verdict": "UNAUTHORIZED_ACTOR",
                "severity": "critical",
                "host": "dc01",
                "event_record_id": rec,
                "target_sid": "S-1-5-21-1000000001-2000000002-3000000003-512",
                "member_sid": f"S-1-5-21-1000000001-2000000002-3000000003-{rec}",
            },
            "annotations": {
                "summary": "failure simulation",
                "runbook": "runbooks/unauthorized-access-change.md",
            },
        }
    ]


def _secs(a: str, b: str) -> float:
    return (
        datetime.fromisoformat(b.replace("Z", "+00:00"))
        - datetime.fromisoformat(a.replace("Z", "+00:00"))
    ).total_seconds()


def f1_webhook_down(ep: Endpoints, compose: Compose, outage_s: float = 30) -> Result:
    compose("stop", "webhook")
    posted = _iso(datetime.now(UTC))
    http.request("POST", f"{ep.alertmanager}/api/v2/alerts", body=_verdict("8101"))
    time.sleep(outage_s)
    compose("start", "webhook")
    http.wait_ready(f"{ep.webhook}/healthz")
    back = _iso(datetime.now(UTC))
    got = _wait_delivery(ep, "UnauthorizedAccessChange", "", ("event_record_id", "8101"), 300)
    at = got.split()[0] if got else None
    obs = {
        "posted_at": posted,
        "webhook_back_at": back,
        "delivered_at": at,
        "outage_s": outage_s,
        "delay_after_return_s": _secs(back, at) if at else None,
    }
    return Result("F1 webhook down during a verdict", got is not None, obs)


COLLECTION = {"WindowsEventCollectionLost", "WindowsEventHostSilent"}


def _ruler_firing(ep: Endpoints) -> set[str]:
    r = http.request(
        "GET", f"{ep.loki}/prometheus/api/v1/alerts", headers={"X-Scope-OrgID": "replay"}
    )
    return {
        a["labels"]["alertname"]
        for a in r["data"]["alerts"]
        if a["labels"].get("alertname") in COLLECTION and a["state"] == "firing"
    }


def _webhook_open(ep: Endpoints) -> set[str]:
    """Collection alerts whose latest delivery to the webhook says firing."""
    last: dict[str, tuple[str, str]] = {}
    for r in _received(ep):
        for a in r["payload"]["alerts"]:
            name = a["labels"].get("alertname")
            if name in COLLECTION and (name not in last or r["received_at"] >= last[name][0]):
                last[name] = (r["received_at"], a["status"])
    return {n for n, (_, st) in last.items() if st == "firing"}


def _beat(ep: Endpoints, rec: int, who: str) -> None:
    beat = RecordedEvent(offset_s=0, event_id=4768, record_id=rec, data={"TargetUserName": who})
    http.request(
        "POST",
        f"{ep.alloy}/loki/api/v1/push",
        body=push_body([beat], datetime.now(UTC), EXTRA_STREAM_LABELS),
    )


def _heartbeat_until_clear(ep: Endpoints, timeout: float = 480) -> None:
    """Send traffic until the ruler, Alertmanager and the webhook all show collection as healthy."""
    deadline = time.monotonic() + timeout
    rec = 8400
    while time.monotonic() < deadline:
        rec += 1
        _beat(ep, rec, "warmup")
        active = http.request("GET", f"{ep.alertmanager}/api/v2/alerts") or []
        am = {a["labels"].get("alertname") for a in active} & COLLECTION
        if not am and not _ruler_firing(ep) and not _webhook_open(ep):
            return
        time.sleep(5)
    raise RuntimeError("collection-loss alert did not clear")


def f2_alertmanager_down(ep: Endpoints, compose: Compose, silence_s: float = 390) -> Result:
    """Alertmanager stops; traffic stops too, so collection loss starts during the outage."""
    _heartbeat_until_clear(ep)
    compose("stop", "alertmanager")
    stopped = _iso(datetime.now(UTC))
    post_error = None
    try:
        http.request("POST", f"{ep.alertmanager}/api/v2/alerts", body=_verdict("8201"), timeout=3)
    except http.HttpError as exc:
        post_error = str(exc)[:160]
    time.sleep(silence_s)  # > 5 min of silence: the ruler fires while Alertmanager is away
    compose("start", "alertmanager")
    http.wait_ready(f"{ep.alertmanager}/-/ready")
    back = _iso(datetime.now(UTC))
    ruler = _wait_delivery(
        ep, {"WindowsEventCollectionLost", "WindowsEventHostSilent"}, stopped, None, 300
    )
    lost = _wait_delivery(ep, "UnauthorizedAccessChange", "", ("event_record_id", "8201"), 20)
    http.request("POST", f"{ep.alertmanager}/api/v2/alerts", body=_verdict("8202"))
    retried = _wait_delivery(ep, "UnauthorizedAccessChange", "", ("event_record_id", "8202"), 60)
    obs = {
        "alertmanager_down_s": round(_secs(stopped, back), 1),
        "correlator_post_while_down": post_error or "accepted (unexpected)",
        "verdict_posted_while_down_ever_delivered": lost is not None,
        "ruler_alert_raised_during_outage_delivered_after_return_s": (
            _secs(back, ruler.split()[0]) if ruler else None
        ),
        "ruler_alert_delivered": ruler.split()[1] if ruler else None,
        "deliveries_after_outage": [
            f"{r['received_at']} {a['status']} {a['labels'].get('alertname')}"
            for r in _received(ep)
            if r["received_at"] >= stopped
            for a in r["payload"]["alerts"]
        ],
        "repost_after_return_delivered": retried is not None,
    }
    ok = post_error is not None and ruler is not None and lost is None and retried is not None
    return Result("F2 Alertmanager down", ok, obs)


def f2b_lost_resolve(
    ep: Endpoints, compose: Compose, silence_s: float = 390, repeat_s: float = 300
) -> Result:
    """The alert is delivered, Alertmanager stops, then the alert clears and fires again."""
    _heartbeat_until_clear(ep)
    quiet = _iso(datetime.now(UTC))
    first = _wait_delivery(ep, "WindowsEventCollectionLost", quiet, None, 600)
    compose("stop", "alertmanager")
    stopped = _iso(datetime.now(UTC))
    _beat(ep, 8601, "flap")
    deadline = time.monotonic() + 120
    while (still_firing := _ruler_firing(ep)) and time.monotonic() < deadline:
        time.sleep(1)
    resolve_lost = "WindowsEventCollectionLost" in _webhook_open(ep)
    time.sleep(silence_s)
    compose("start", "alertmanager")
    http.wait_ready(f"{ep.alertmanager}/-/ready")
    back = _iso(datetime.now(UTC))
    again = _wait_delivery(ep, "WindowsEventCollectionLost", stopped, None, repeat_s + 240)
    obs = {
        "first_delivery": first,
        "alert_cleared_during_outage": not still_firing,
        "resolve_lost": resolve_lost,
        "alertmanager_down_s": round(_secs(stopped, back), 1),
        "repeat_interval_s": repeat_s,
        "new_alert_delivered_after_return_s": _secs(back, again.split()[0]) if again else None,
    }
    # With the persisted notification log the delay is bounded by repeat_interval, not zero.
    ok = first is not None and not still_firing and resolve_lost and again is not None
    return Result("F2b lost resolve across an Alertmanager restart", ok, obs)


def _group_change(ep: Endpoints, rec: int) -> datetime:
    now = datetime.now(UTC)
    ev = RecordedEvent(offset_s=0, event_id=4728, record_id=rec, data={"TargetSid": "S-1-5-32-544"})
    http.request(
        "POST", f"{ep.alloy}/loki/api/v1/push", body=push_body([ev], now, EXTRA_STREAM_LABELS)
    )
    return now


def _stored(ep: Endpoints, rec: int, sent: datetime) -> bool:
    out = http.request(
        "GET",
        f"{ep.loki}/loki/api/v1/query_range",
        headers={"X-Scope-OrgID": "replay"},
        params={
            "query": '{source="windowsevent", event_id="4728"}',
            "start": str(int((sent.timestamp() - 60) * 1e9)),
            "limit": "100",
        },
    )
    lines = [json.loads(v[1]) for s in out["data"]["result"] for v in s["values"]]
    return any(x.get("eventRecordID") == rec for x in lines)


def f3_loki_restart(ep: Endpoints, compose: Compose) -> Result:
    now = _group_change(ep, 8301)
    time.sleep(5)
    compose("restart", "loki")
    http.wait_ready(f"{ep.loki}/ready", timeout=180)
    survived = _stored(ep, 8301, now)
    am_ok = wh_ok = True
    try:
        http.request("GET", f"{ep.alertmanager}/-/ready", timeout=3)
    except http.HttpError:
        am_ok = False
    try:
        http.request("GET", f"{ep.webhook}/healthz", timeout=3)
    except http.HttpError:
        wh_ok = False
    rules = http.request(
        "GET", f"{ep.loki}/prometheus/api/v1/rules", headers={"X-Scope-OrgID": "replay"}
    )
    n_rules = sum(len(g["rules"]) for g in rules["data"]["groups"])
    obs = {
        "line_survived_restart": survived,
        "alertmanager_reachable": am_ok,
        "webhook_reachable": wh_ok,
        "ruler_rules_loaded": n_rules,
    }
    return Result("F3 Loki restart", survived and am_ok and wh_ok and n_rules == 2, obs)


def f4_long_loki_outage(
    ep: Endpoints, compose: Compose, outage_s: float = 480, wait_s: float = 90
) -> Result:
    """An event sent while Loki is down still arrives later."""
    compose("stop", "loki")
    sent = _group_change(ep, 8701)
    time.sleep(outage_s)
    compose("start", "loki")
    http.wait_ready(f"{ep.loki}/ready", timeout=180)
    back = time.monotonic()
    while not (arrived := _stored(ep, 8701, sent)) and time.monotonic() - back < wait_s:
        time.sleep(2)
    obs = {
        "outage_s": outage_s,
        "event_arrived": arrived,
        "waited_after_return_s": round(time.monotonic() - back, 1),
    }
    return Result("F4 long Loki outage", arrived, obs)


def run(ep: Endpoints, compose_file: Path) -> list[Result]:
    compose = Compose(compose_file)
    for url in (f"{ep.loki}/ready", f"{ep.alertmanager}/-/ready", f"{ep.webhook}/healthz"):
        http.wait_ready(url)
    # a fresh stack has no events yet, so its own collection-loss alert is expected
    leftover = [
        r
        for r in _received(ep)
        if any(a["labels"].get("alertname") not in COLLECTION for a in r["payload"]["alerts"])
    ]
    if leftover:
        raise RuntimeError("webhook already holds deliveries; restart the stack")
    return [
        f1_webhook_down(ep, compose),
        f2_alertmanager_down(ep, compose),
        f2b_lost_resolve(ep, compose),
        f3_loki_restart(ep, compose),
        f4_long_loki_outage(ep, compose),
    ]
