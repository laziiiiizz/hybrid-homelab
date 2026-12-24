"""Load fixtures, deduplicate, run rules, and check scenario expectations."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from .config import DetectionConfig
from .errors import FixtureError
from .linux import parse_heartbeat, parse_linux
from .model import NormalizedEvent
from .rules import RULES, SEVERITIES, Alert
from .windows import parse_ts, parse_windows

MAX_SCENARIO_BYTES = 1_000_000
_PARSERS = {"windows": parse_windows, "linux": parse_linux, "heartbeat": parse_heartbeat}
RULE_IDS = frozenset(r.rule_id for r in RULES)


def parse_event(raw: Any) -> NormalizedEvent:
    if not isinstance(raw, dict):
        raise FixtureError("event must be an object")
    if raw.get("synthetic") is not True:
        raise FixtureError(f"{raw.get('fixture_id', '?')}: synthetic must be true")
    kind = raw.get("kind")
    if kind not in _PARSERS:
        raise FixtureError(f"{raw.get('fixture_id', '?')}: unknown kind {kind!r}")
    return _PARSERS[kind](raw)


def _content(e: NormalizedEvent) -> tuple[Any, ...]:
    return (
        e.ts,
        e.action,
        e.event_id,
        e.actor,
        e.target,
        e.group,
        e.src_ip,
        tuple(sorted(e.detail.items())),
    )


def dedupe_with_conflicts(
    events: Sequence[NormalizedEvent],
) -> tuple[list[NormalizedEvent], list[tuple[NormalizedEvent, NormalizedEvent]]]:
    seen: dict[tuple[Any, ...], NormalizedEvent] = {}
    out: list[NormalizedEvent] = []
    conflicts: list[tuple[NormalizedEvent, NormalizedEvent]] = []
    seen_conflicts: set[tuple[Any, ...]] = set()
    for e in sorted(events, key=lambda x: (x.ts, x.host, x.record_id or 0, x.fixture_id)):
        k = e.dedupe_key()
        first = seen.get(k)
        if first is None:
            seen[k] = e
            out.append(e)
        elif _content(first) != _content(e) and (k, _content(e)) not in seen_conflicts:
            # one alert per distinct conflicting copy, however often it is replayed
            seen_conflicts.add((k, _content(e)))
            conflicts.append((first, e))
    return out, conflicts


def dedupe(events: Sequence[NormalizedEvent]) -> list[NormalizedEvent]:
    return dedupe_with_conflicts(events)[0]


def _conflict_alerts(conflicts: Sequence[tuple[NormalizedEvent, NormalizedEvent]]) -> list[Alert]:
    # Same host/source/record id with different content: replay with edits, or a collector bug.
    return [
        Alert(
            "HL-DET-011",
            "high",
            "evidence-integrity",
            "ticket",
            b.ts,
            b.host,
            f"{b.source.value}:{b.record_id}",
            (a.fixture_id, b.fixture_id),
            None,
        )
        for a, b in conflicts
    ]


def evaluate(
    events: Sequence[NormalizedEvent], cfg: DetectionConfig, until: datetime | None = None
) -> list[Alert]:
    evs, conflicts = dedupe_with_conflicts(events)
    alerts = [a for rule in RULES for a in rule.evaluate(evs, cfg, until)]
    alerts += _conflict_alerts(conflicts)
    return sorted(alerts, key=lambda a: (a.ts, a.rule_id, a.fingerprint))


@dataclass
class Scenario:
    scenario_id: str
    title: str
    events: list[NormalizedEvent]
    config: DetectionConfig
    expected: Counter[str]
    absent_rules: frozenset[str]
    until: datetime | None = None
    expected_detail: list[dict[str, Any]] = field(default_factory=list)


def load_scenario(path: Path) -> Scenario:
    try:
        return _load_scenario(path)
    except FixtureError:
        raise
    except (ValueError, TypeError, KeyError, RecursionError, OSError) as exc:
        raise FixtureError(f"{path.name}: {type(exc).__name__}: {exc}") from exc


def _load_scenario(path: Path) -> Scenario:
    if path.is_symlink() or not path.is_file():
        raise FixtureError(f"{path.name}: must be a regular file, not a link")
    with path.open("rb") as fh:
        data = fh.read(MAX_SCENARIO_BYTES + 1)
    if len(data) > MAX_SCENARIO_BYTES:
        raise FixtureError(f"{path.name}: larger than {MAX_SCENARIO_BYTES} bytes")
    raw = json.loads(data.decode("utf-8"))
    if not isinstance(raw, dict):
        raise FixtureError(f"{path.name}: scenario must be an object")
    sid = raw.get("scenario_id")
    if not isinstance(sid, str) or not path.stem.startswith(sid):
        raise FixtureError(f"{path.name}: scenario_id must prefix the file name")
    events_raw = raw.get("events")
    if not isinstance(events_raw, list) or not events_raw:
        raise FixtureError(f"{sid}: events must be a non-empty list")
    events = [parse_event(e) for e in events_raw]
    ids = [e.fixture_id for e in events]
    if any(not i or i == "?" for i in ids) or len(set(ids)) != len(ids):
        raise FixtureError(f"{sid}: every event needs a unique, non-empty fixture_id")
    expect = raw.get("expect")
    if not isinstance(expect, dict):
        raise FixtureError(f"{sid}: expect required")
    alerts = expect.get("alerts", [])
    absent = expect.get("absent_rules", [])
    if not isinstance(alerts, list) or not isinstance(absent, list):
        raise FixtureError(f"{sid}: expect.alerts and expect.absent_rules must be lists")
    counts: Counter[str] = Counter()
    for a in alerts:
        if not isinstance(a, dict) or a.get("rule_id") not in RULE_IDS:
            raise FixtureError(f"{sid}: expected alert with unknown rule_id")
        if "severity" in a and a["severity"] not in SEVERITIES:
            raise FixtureError(f"{sid}: bad severity {a['severity']!r}")
        for ev in a.get("evidence", []):
            if ev not in ids:
                raise FixtureError(f"{sid}: evidence {ev!r} is not a fixture in this scenario")
        count = a.get("count", 1)
        if not isinstance(count, int) or isinstance(count, bool) or count < 1:
            raise FixtureError(f"{sid}: count must be a positive integer")
        counts[a["rule_id"]] += count
    if not all(isinstance(r, str) for r in absent):
        raise FixtureError(f"{sid}: absent_rules must be rule id strings")
    if set(absent) - RULE_IDS or set(absent) & set(counts):
        raise FixtureError(f"{sid}: absent_rules must be known and not also expected")
    until = raw.get("evaluate_until")
    cfg_raw = raw.get("config", {})
    if not isinstance(cfg_raw, dict):
        raise FixtureError(f"{sid}: config must be an object")
    return Scenario(
        scenario_id=sid,
        title=str(raw.get("title", "")),
        events=events,
        config=DetectionConfig.from_dict(cfg_raw),
        expected=counts,
        absent_rules=frozenset(absent),
        until=parse_ts(until, sid) if until is not None else None,
        expected_detail=[a for a in alerts if isinstance(a, dict)],
    )


@dataclass(frozen=True)
class ScenarioResult:
    scenario_id: str
    passed: bool
    problems: tuple[str, ...]
    alerts: tuple[Alert, ...]


def run_scenario(sc: Scenario) -> ScenarioResult:
    alerts = evaluate(sc.events, sc.config, sc.until)
    actual = Counter(a.rule_id for a in alerts)
    problems = []
    if actual != sc.expected:
        problems.append(
            f"alert counts {dict(sorted(actual.items()))} != "
            f"expected {dict(sorted(sc.expected.items()))}"
        )
    for rid in sc.absent_rules:
        if actual[rid]:
            problems.append(f"{rid} fired but is listed as absent")
    for exp in sc.expected_detail:
        # severity and evidence must hold on the same alert
        def fits(a: Alert, exp: dict[str, Any] = exp) -> bool:
            return (
                a.rule_id == exp["rule_id"]
                and ("severity" not in exp or a.severity == exp["severity"])
                and set(exp.get("evidence", [])) <= set(a.evidence)
            )

        if not any(fits(a) for a in alerts):
            problems.append(f"{exp['rule_id']}: no single alert matches {exp}")
    return ScenarioResult(sc.scenario_id, not problems, tuple(problems), tuple(alerts))


def load_dir(directory: Path) -> list[Scenario]:
    if not directory.is_dir():
        raise FixtureError(f"{directory}: not a directory")
    paths = sorted(directory.glob("*.json"))
    if not paths:
        raise FixtureError(f"{directory}: no *.json scenarios")
    return [load_scenario(p) for p in paths]
