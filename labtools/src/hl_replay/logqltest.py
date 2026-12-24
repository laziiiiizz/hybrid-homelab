"""promtool-style unit tests for Loki ruler alert rules, evaluated by a real Loki.

Loki ships no offline rule tester. This pushes each test's input streams into a fresh tenant,
then runs the rule's LogQL as an instant query at each eval_time and compares the result,
plus the rule's own labels, with the expected alerts. Rules with a non-zero `for` are refused
rather than half-tested.
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from . import http
from .durations import seconds

HISTORY_MINUTES = 100


@dataclass(frozen=True)
class Rule:
    alert: str
    expr: str
    labels: dict[str, str]
    annotations: dict[str, str]


@dataclass
class CaseResult:
    test: str
    eval_time: str
    alertname: str
    ok: bool
    detail: str


def load_rules(files: list[Path]) -> dict[str, Rule]:
    rules: dict[str, Rule] = {}
    for f in files:
        doc = yaml.safe_load(f.read_text(encoding="utf-8"))
        for group in doc.get("groups", []):
            for r in group.get("rules", []):
                if "alert" not in r:
                    continue
                if seconds(r.get("for", "0s")) != 0:
                    raise ValueError(
                        f"{r['alert']}: non-zero 'for' is not supported by this tester"
                    )
                if r["alert"] in rules:
                    raise ValueError(f"duplicate alert name {r['alert']}")
                for key in ("summary", "runbook"):
                    if not r.get("annotations", {}).get(key):
                        raise ValueError(f"{r['alert']}: annotation {key} missing")
                rules[r["alert"]] = Rule(
                    r["alert"],
                    r["expr"],
                    {str(k): str(v) for k, v in r.get("labels", {}).items()},
                    {str(k): str(v) for k, v in r.get("annotations", {}).items()},
                )
    return rules


def _stream_values(spec: dict[str, Any], base: datetime) -> list[list[str]]:
    start = seconds(spec["from"])
    end = seconds(spec["to"])
    step = seconds(spec["every"])
    if step <= 0 or end < start:
        raise ValueError(f"bad stream range {spec}")
    out = []
    t = start
    i = 0
    while t <= end:
        ts = base + timedelta(seconds=t)
        line = {"event_id": spec["labels"].get("event_id", ""), "seq": i, "synthetic": True}
        out.append([str(int(ts.timestamp() * 1_000_000_000)), json.dumps(line)])
        t += step
        i += 1
    return out


def _canon(labels: dict[str, str]) -> str:
    return json.dumps(dict(sorted(labels.items())))


def run_file(test_file: Path, loki: str, base: datetime | None = None) -> list[CaseResult]:
    doc = yaml.safe_load(test_file.read_text(encoding="utf-8"))
    rules = load_rules([(test_file.parent / p).resolve() for p in doc["rule_files"]])
    if base is None:
        now = datetime.now(UTC).replace(second=0, microsecond=0)
        # Loki asks ingesters only for the last 3h (query_ingesters_within); nothing is
        # flushed to storage during a test, so all test data must stay inside that window.
        base = now - timedelta(minutes=HISTORY_MINUTES)
    latest = max(
        (seconds(c["eval_time"]) for t in doc["tests"] for c in t["alert_rule_test"]), default=0
    )
    if latest > (HISTORY_MINUTES - 5) * 60:
        raise ValueError(
            f"eval_time {latest:.0f}s is beyond the {HISTORY_MINUTES - 5}m test window"
        )
    results: list[CaseResult] = []
    tested: set[str] = set()
    for test in doc["tests"]:
        tenant = f"ruletest-{secrets.token_hex(6)}"
        hdr = {"X-Scope-OrgID": tenant}
        streams = [
            {
                "stream": {str(k): str(v) for k, v in s["labels"].items()},
                "values": _stream_values(s, base),
            }
            for s in test.get("input_streams", [])
        ]
        if streams:
            http.request("POST", f"{loki}/loki/api/v1/push", body={"streams": streams}, headers=hdr)
        for case in test["alert_rule_test"]:
            name = case["alertname"]
            if name not in rules:
                raise ValueError(f"{test['name']}: unknown alert {name}")
            tested.add(name)
            rule = rules[name]
            t = base + timedelta(seconds=seconds(case["eval_time"]))
            got = _instant(loki, hdr, rule.expr, t)
            got_alerts = sorted(_canon({**g, **rule.labels}) for g in got)
            exp_alerts = sorted(
                _canon({str(k): str(v) for k, v in a.get("exp_labels", {}).items()})
                for a in case.get("exp_alerts", [])
            )
            ok = got_alerts == exp_alerts
            detail = "" if ok else f"expected {exp_alerts}, got {got_alerts}"
            results.append(CaseResult(test["name"], str(case["eval_time"]), name, ok, detail))
    untested = sorted(set(rules) - tested)
    if untested:
        results.append(CaseResult("coverage", "-", ",".join(untested), False, "rule never tested"))
    return results


def _instant(loki: str, hdr: dict[str, str], expr: str, t: datetime) -> list[dict[str, str]]:
    params = {"query": expr, "time": str(int(t.timestamp() * 1_000_000_000))}
    out = http.request("GET", f"{loki}/loki/api/v1/query", params=params, headers=hdr)
    data = out["data"]
    if data["resultType"] not in ("vector",):
        raise ValueError(f"rule expr must return a vector, got {data['resultType']}")
    return [{str(k): str(v) for k, v in r["metric"].items()} for r in data["result"]]
