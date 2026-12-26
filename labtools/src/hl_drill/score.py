"""Score a drill: misses and false alerts with Wilson intervals, clock-corrected latency.

Inputs: a drill record (plan + the TimeCreated each change actually got), the webhook deliveries
(received.jsonl from the lab receiver or an hl_evidence bundle), and the DC clock offset.
Clock offset convention: offset_s = DC clock minus LNX01 clock (hl_evidence SNTP from LNX01).
Event time on the LNX01 clock = TimeCreated - offset_s. Webhook receipt is on the LNX01 clock.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from .stats import percentile, wilson

DETECTION = "UnauthorizedAccessChange"
COLLECTION = "WindowsEventCollectionLost"
P95_TARGET_S = 300.0


@dataclass
class Score:
    n_unauthorized: int
    n_authorized: int
    misses: list[str] = field(default_factory=list)
    false_alerts: list[str] = field(default_factory=list)
    unmatched_alerts: list[dict[str, str]] = field(default_factory=list)
    latencies_s: dict[str, float] = field(default_factory=dict)
    clock_corrected: bool = False
    collection_loss_s: float | None = None
    collection_loss_window_s: tuple[int, int] = (300, 420)
    problems: list[str] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        miss_lo, miss_hi = wilson(len(self.misses), self.n_unauthorized)
        fa_lo, fa_hi = wilson(len(self.false_alerts), self.n_authorized)
        lat = list(self.latencies_s.values())
        out: dict[str, Any] = {
            "missed_unauthorized": f"{len(self.misses)}/{self.n_unauthorized}",
            "missed_rate_wilson95": [round(miss_lo, 4), round(miss_hi, 4)],
            "false_alerts_on_authorized": f"{len(self.false_alerts)}/{self.n_authorized}",
            "false_alert_rate_wilson95": [round(fa_lo, 4), round(fa_hi, 4)],
            "unmatched_alerts": len(self.unmatched_alerts),
            "latency_clock_corrected": self.clock_corrected,
            "problems": self.problems,
        }
        if lat:
            out["latency_s"] = {
                "n": len(lat),
                "median": round(percentile(lat, 50), 3),
                "p95": round(percentile(lat, 95), 3),
                "max": round(max(lat), 3),
            }
            out["p95_under_5_min"] = percentile(lat, 95) < P95_TARGET_S
        lo, hi = self.collection_loss_window_s
        out["collection_loss_alert_s"] = self.collection_loss_s
        out["collection_loss_in_window"] = (
            None if self.collection_loss_s is None else lo <= self.collection_loss_s <= hi
        )
        out["acceptance"] = (
            not self.misses
            and not self.false_alerts
            and not self.problems
            and bool(lat)
            and out.get("p95_under_5_min") is True
            and out["collection_loss_in_window"] is True
            and self.clock_corrected
        )
        return out


def _t(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def load_deliveries(path: Path) -> list[dict[str, Any]]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        rec = json.loads(line)
        for alert in rec["payload"]["alerts"]:
            rows.append(
                {
                    "received_at": rec["received_at"],
                    "status": alert["status"],
                    "labels": alert["labels"],
                }
            )
    return rows


def score(
    record: dict[str, Any], deliveries: list[dict[str, Any]], offset_s: float | None
) -> Score:
    if record.get("schema") != "hl-drill-record/1":
        raise ValueError("not an hl-drill-record/1")
    changes = record["changes"]
    sc = Score(
        n_unauthorized=sum(c["kind"] == "unauthorized" for c in changes),
        n_authorized=sum(c["kind"] == "authorized" for c in changes),
        clock_corrected=offset_s is not None,
    )
    if sc.n_unauthorized == 0 or sc.n_authorized == 0:
        raise ValueError("a drill needs both authorized and unauthorized changes")
    if offset_s is None:
        sc.problems.append("no clock offset: latency is not corrected")
    off = offset_s or 0.0
    by_rec = {str(c["record_id"]): c for c in changes}
    by_pair: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for c in changes:
        by_pair.setdefault((c["member_sid"], c["target_sid"]), []).append(c)
    first: dict[str, datetime] = {}
    for d in sorted(deliveries, key=lambda x: x["received_at"]):
        if d["status"] != "firing" or d["labels"].get("alertname") != DETECTION:
            continue
        lab = d["labels"]
        if "event_record_id" in lab:
            c = by_rec.get(lab["event_record_id"])
        else:
            pair = by_pair.get((lab.get("member_sid", ""), lab.get("target_sid", "")), [])
            c = pair[0] if len(pair) == 1 else None
        if c is None:
            sc.unmatched_alerts.append(lab)
            continue
        first.setdefault(c["change_id"], _t(d["received_at"]))
    for c in changes:
        cid = c["change_id"]
        if "time_created" not in c:
            sc.problems.append(f"{cid} has no time_created: was it executed?")
            continue
        if c["kind"] == "unauthorized":
            if cid not in first:
                sc.misses.append(cid)
            else:
                event_local = _t(c["time_created"]).timestamp() - off
                lat = first[cid].timestamp() - event_local
                if lat < 0:
                    sc.problems.append(
                        f"{cid} alert arrived before the event; check the clock offset"
                    )
                sc.latencies_s[cid] = lat
        elif cid in first:
            sc.false_alerts.append(cid)
    stop = record.get("collection_loss_stop_at")
    if stop:
        lost = [
            _t(d["received_at"])
            for d in deliveries
            if d["status"] == "firing"
            and d["labels"].get("alertname") == COLLECTION
            and _t(d["received_at"]) >= _t(stop)
        ]
        sc.collection_loss_s = (min(lost) - _t(stop)).total_seconds() if lost else None
        if not lost:
            sc.problems.append("collection-loss test ran but no collection-loss alert arrived")
    else:
        sc.problems.append("collection-loss test not recorded")
    win = record.get("collection_loss_window_s")
    if win:
        sc.collection_loss_window_s = (int(win[0]), int(win[1]))
    return sc


def render(summary: dict[str, Any], drill_id: str, live: bool) -> str:
    kind = "LIVE drill" if live else "OFFLINE replay (not a live measurement)"
    miss = summary["missed_rate_wilson95"]
    fa = summary["false_alert_rate_wilson95"]
    lines = [
        f"# Drill score: {drill_id} ({kind})",
        "",
        "| Measure | Result | Target |",
        "|---|---|---|",
        f"| Missed unauthorized changes | {summary['missed_unauthorized']}, "
        f"95% Wilson {miss[0]:.3f} to {miss[1]:.3f} | 0 |",
        f"| False alerts on approved changes | {summary['false_alerts_on_authorized']}, "
        f"95% Wilson {fa[0]:.3f} to {fa[1]:.3f} | 0 |",
    ]
    lat = summary.get("latency_s")
    if lat:
        lines.append(
            f"| Detection latency (s), n={lat['n']} | median {lat['median']}, "
            f"p95 {lat['p95']}, max {lat['max']} | p95 < 300 |"
        )
    lines.append(
        f"| Collection-loss alert after stop (s) | {summary['collection_loss_alert_s']} "
        "| 300 to 420 |"
    )
    lines += [
        "",
        f"Clock-corrected: {summary['latency_clock_corrected']}. "
        f"Unmatched alerts: {summary['unmatched_alerts']}. Acceptance: {summary['acceptance']}.",
        "",
    ]
    if summary["problems"]:
        lines += ["Problems:", *[f"- {p}" for p in summary["problems"]], ""]
    lines.append("Zero misses in 20 is not 'perfect': the upper 95% Wilson bound is about 16%.")
    return "\n".join(lines) + "\n"
