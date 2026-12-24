"""HL-REC-012 diagnosis: where does a collection-loss alert raised during an outage stop?

Polls three hops every 10 s from the stop until `after_s` past the restart: the Loki ruler's own
alert state, Alertmanager's alerts, and the webhook. Needs the replay stack up.
"""

from __future__ import annotations

import json
import sys
import time
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from hl_replay import http
from hl_replay.events import RecordedEvent, push_body
from hl_replay.failsim import Compose, _heartbeat_until_clear
from hl_replay.replay import EXTRA_STREAM_LABELS, Endpoints

NAMES = {"WindowsEventCollectionLost", "WindowsEventHostSilent"}


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def snapshot(ep: Endpoints, phase: str, since: str) -> dict[str, object]:
    snap: dict[str, object] = {"t": now(), "phase": phase}
    try:
        r = http.request(
            "GET", f"{ep.loki}/prometheus/api/v1/alerts", headers={"X-Scope-OrgID": "replay"}
        )
        snap["ruler"] = sorted(
            f"{a['labels']['alertname']}:{a['state']}"
            for a in r["data"]["alerts"]
            if a["labels"].get("alertname") in NAMES
        )
    except Exception as exc:
        snap["ruler"] = f"error {str(exc)[:80]}"
    try:
        am = http.request("GET", f"{ep.alertmanager}/api/v2/alerts", timeout=3) or []
        snap["alertmanager"] = sorted(
            f"{a['labels']['alertname']}:{a['status']['state']}"
            for a in am
            if a["labels"].get("alertname") in NAMES
        )
    except Exception as exc:
        snap["alertmanager"] = f"down ({str(exc)[:40]})"
    rec = http.request("GET", f"{ep.webhook}/received") or []
    snap["webhook"] = sorted(
        {
            f"{a['labels'].get('alertname')}:{a['status']}"
            for r in rec
            if r["received_at"] >= since
            for a in r["payload"]["alerts"]
            if a["labels"].get("alertname") in NAMES
        }
    )
    return snap


def _ruler_firing(ep: Endpoints) -> bool:
    r = http.request(
        "GET", f"{ep.loki}/prometheus/api/v1/alerts", headers={"X-Scope-OrgID": "replay"}
    )
    return any(
        a["labels"].get("alertname") == "WindowsEventCollectionLost" and a["state"] == "firing"
        for a in r["data"]["alerts"]
    )


def _flap(ep: Endpoints, log: list[dict[str, object]]) -> None:
    """Let collection loss fire with Alertmanager up, then one event resolves it."""
    since = now()
    while not _ruler_firing(ep):
        log.append(snapshot(ep, "silence, alertmanager up", since))
        time.sleep(10)
    time.sleep(30)  # let the first delivery happen
    beat = RecordedEvent(offset_s=0, event_id=4768, record_id=9901, data={"TargetUserName": "flap"})
    http.request(
        "POST",
        f"{ep.alloy}/loki/api/v1/push",
        body=push_body([beat], datetime.now(UTC), EXTRA_STREAM_LABELS),
    )
    while _ruler_firing(ep):
        log.append(snapshot(ep, "one event sent, waiting for the ruler to resolve", since))
        time.sleep(2)


def main(
    compose_file: str, out: str, mode: str = "clean", silence_s: float = 390, after_s: float = 420
) -> int:
    ep, compose = Endpoints(), Compose(Path(compose_file))
    _heartbeat_until_clear(ep)
    log: list[dict[str, object]] = []
    if mode == "flap":
        _flap(ep, log)
    compose("stop", "alertmanager")
    stopped = now()
    end = time.monotonic() + silence_s
    while time.monotonic() < end:
        log.append(snapshot(ep, "alertmanager down", stopped))
        time.sleep(10)
    compose("start", "alertmanager")
    http.wait_ready(f"{ep.alertmanager}/-/ready")
    back = now()
    end = time.monotonic() + after_s
    while time.monotonic() < end:
        log.append(snapshot(ep, "alertmanager back", stopped))
        time.sleep(10)
    Path(out).write_text(
        json.dumps({"mode": mode, "stopped": stopped, "back": back, "polls": log}, indent=1) + "\n",
        encoding="utf-8",
    )
    for s in log:
        print(
            s["t"],
            s["phase"],
            "| ruler",
            s["ruler"],
            "| am",
            s["alertmanager"],
            "| wh",
            s["webhook"],
        )
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:4]))
