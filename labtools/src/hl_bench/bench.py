"""Benchmarks: identity checks and the reference sync at growing directory sizes, and (with the
replay stack) how fast events pushed through Alloy become queryable in Loki.

Numbers depend on the machine; each result records the Python version and host so runs on a PC
and in the cloud are not confused.
"""

from __future__ import annotations

import json
import platform
import statistics
import time
from datetime import UTC, datetime
from typing import Any

from hl_iga import checks, data, dataset, reconcile


def _timed(fn: Any, repeat: int) -> float:
    runs = []
    for _ in range(repeat):
        t = time.perf_counter()
        fn()
        runs.append(time.perf_counter() - t)
    return statistics.median(runs)


def identity_scale(
    sizes: tuple[int, ...] = (50, 1000, 10000), repeat: int = 3
) -> list[dict[str, Any]]:
    cfg = data.Config(admin_allowlist=("svc-backup",))
    out = []
    for n in sizes:
        hr = dataset.hr_feed(n, 42)
        ad = dataset.messy_directory(hr, 42)
        steps = reconcile.plan(hr, ad, cfg)
        final, rounds = reconcile.converge(hr, ad, cfg)
        after = checks.run_all(checks.World(hr, final, cfg))
        out.append(
            {
                "people": n,
                "accounts": len(ad),
                "checks_s": round(
                    _timed(lambda hr=hr, ad=ad: checks.run_all(checks.World(hr, ad, cfg)), repeat),
                    4,
                ),
                "plan_s": round(
                    _timed(lambda hr=hr, ad=ad: reconcile.plan(hr, ad, cfg), repeat), 4
                ),
                "plan_steps": len(steps),
                "rounds": rounds,
                "findings_after_converge": len(after),
                "converge_s": round(
                    _timed(lambda hr=hr, ad=ad: reconcile.converge(hr, ad, cfg), repeat), 4
                ),
            }
        )
    return out


def replay_ingest(n_events: int = 5000, batch: int = 500, timeout_s: float = 120) -> dict[str, Any]:
    """Push n_events into a fresh Loki tenant and time until a query returns them all."""
    from hl_replay import http
    from hl_replay.events import RecordedEvent, push_body
    from hl_replay.replay import EXTRA_STREAM_LABELS, Endpoints

    ep = Endpoints()
    http.wait_ready(f"{ep.loki}/ready")
    start = datetime.now(UTC)
    t0 = time.perf_counter()
    for i in range(0, n_events, batch):
        evs = [
            RecordedEvent(
                offset_s=0, event_id=4768, record_id=200000 + j, data={"TargetUserName": "bench"}
            )
            for j in range(i, min(i + batch, n_events))
        ]
        http.request(
            "POST",
            f"{ep.alloy}/loki/api/v1/push",
            body=push_body(evs, datetime.now(UTC), EXTRA_STREAM_LABELS),
        )
    pushed = time.perf_counter() - t0
    query = 'sum(count_over_time({source="windowsevent"} |= "bench" [10m]))'
    got = 0
    while time.perf_counter() - t0 < timeout_s:
        res = http.request(
            "GET",
            f"{ep.loki}/loki/api/v1/query",
            headers={"X-Scope-OrgID": "replay"},
            params={"query": query, "time": str(int(time.time() * 1e9))},
        )
        vals = res["data"]["result"]
        got = int(float(vals[0]["value"][1])) if vals else 0
        if got >= n_events:
            break
        time.sleep(0.5)
    total = time.perf_counter() - t0
    return {
        "events": n_events,
        "batch": batch,
        "push_s": round(pushed, 3),
        "all_queryable_s": round(total, 3) if got >= n_events else None,
        "queryable": got,
        "events_per_s": round(n_events / total, 1) if got >= n_events else None,
        "started_utc": start.isoformat().replace("+00:00", "Z"),
    }


def environment() -> dict[str, str]:
    return {
        "python": platform.python_version(),
        "machine": platform.machine(),
        "system": platform.system(),
        "processor_count": str(__import__("os").cpu_count()),
    }


def main(with_stack: bool = False) -> dict[str, Any]:
    res: dict[str, Any] = {"environment": environment(), "identity_scale": identity_scale()}
    if with_stack:
        res["replay_ingest"] = replay_ingest()
    print(json.dumps(res, indent=1))
    return res
