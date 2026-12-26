"""hl_replay pieces that need no running stack, plus static checks of the HL-01/02/03/09 files."""

from __future__ import annotations

import json
import re
import threading
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from types import ModuleType

import pytest
import yaml

from hl_replay import logqltest
from hl_replay.durations import seconds
from hl_replay.events import RecordedEvent, load_events, push_body

ALLOWED = {
    4624,
    4625,
    4740,
    4768,
    4771,
    4776,
    4720,
    4722,
    4725,
    4726,
    4728,
    4729,
    4732,
    4733,
    4756,
    4757,
    4719,
    1102,
}


def test_durations() -> None:
    assert seconds("14m59s") == 899
    assert seconds("1h") == 3600
    assert seconds("30s") == 30
    for bad in ("", "5", "5x", "m5", "1h 2m"):
        with pytest.raises(ValueError):
            seconds(bad)


def test_recorded_event_line_shape() -> None:
    start = datetime(2026, 12, 20, 1, 0, tzinfo=UTC)
    e = RecordedEvent(90, 4728, 7, {"TargetSid": "S-1-5-21-1-2-3-512"})
    line = e.line(start)
    assert line["event_id"] == 4728
    assert line["timeCreated"] == "2026-12-20T01:01:30.000000Z"
    assert "<Data Name='TargetSid'>S-1-5-21-1-2-3-512</Data>" in line["event_data"]
    assert "event_id" not in RecordedEvent(0, None, 8).line(start)


def test_push_body_is_sorted_and_nanoseconds() -> None:
    start = datetime(2026, 12, 20, tzinfo=UTC)
    body = push_body([RecordedEvent(60, 4768, 2), RecordedEvent(0, 4768, 1)], start, {"job": "x"})
    vals = body["streams"][0]["values"]
    assert [json.loads(v[1])["eventRecordID"] for v in vals] == [1, 2]
    assert vals[1][0] == str(int(start.timestamp() + 60) * 1_000_000_000)


def test_load_events_refuses_unmarked(tmp_path: Path) -> None:
    p = tmp_path / "e.json"
    p.write_text(json.dumps([{"offset_s": 0, "event_id": 4768, "record_id": 1}]), encoding="utf-8")
    with pytest.raises(ValueError, match="synthetic"):
        load_events(p)


def test_replay_fixtures_load_and_are_synthetic(repo: Path) -> None:
    events = load_events(repo / "monitoring/replay/fixtures/recorded-events.json")
    assert len({e.record_id for e in events}) == len(events)
    assert any(e.event_id is None for e in events)
    assert any(e.event_id not in ALLOWED and e.event_id is not None for e in events)


def test_expected_alerts_match_verdicts(repo: Path) -> None:
    fx = repo / "monitoring/replay/fixtures"
    verdicts = json.loads((fx / "verdicts.json").read_text(encoding="utf-8"))["verdicts"]
    expected = json.loads((fx / "expected-alerts.json").read_text(encoding="utf-8"))
    alerting = {str(v["record_id"]) for v in verdicts if v["verdict"] != "AUTHORIZED"}
    det = {
        n["labels"]["event_record_id"]
        for n in expected["notifications"]
        if n["route"] == "detections"
    }
    assert det == alerting
    assert all(v["synthetic"] is True for v in verdicts)


def _ids_from(text: str) -> set[int]:
    return {int(x) for x in re.findall(r"\d{4}", text)}


def test_event_allow_list_agrees_everywhere(repo: Path) -> None:
    pipeline = (repo / "monitoring/alloy/hl_pipeline.alloy").read_text(encoding="utf-8")
    config = (repo / "monitoring/alloy/config.alloy").read_text(encoding="utf-8")
    contract = (repo / "docs/detection-contract.md").read_text(encoding="utf-8")
    sel = re.search(r'selector\s*=\s*"(.*)"', pipeline)
    xpath = re.search(r'xpath_query\s*=\s*"(.*)"', config)
    assert sel and xpath
    assert _ids_from(sel.group(1)) == ALLOWED
    assert _ids_from(xpath.group(1)) == ALLOWED
    allowed_section = contract.split("Allowed event IDs:")[1].split("## 2.")[0]
    assert _ids_from(allowed_section) == ALLOWED


def test_pipeline_keeps_exactly_three_labels(repo: Path) -> None:
    pipeline = (repo / "monitoring/alloy/hl_pipeline.alloy").read_text(encoding="utf-8")
    keep = re.search(r"stage\.label_keep\s*{\s*values\s*=\s*\[(.*?)\]", pipeline, re.S)
    assert keep and sorted(re.findall(r'"(\w+)"', keep.group(1))) == ["event_id", "host", "source"]
    assert "exclude_event_message  = true" in (repo / "monitoring/alloy/config.alloy").read_text(
        encoding="utf-8"
    )


@pytest.mark.parametrize("name", ["config.alloy", "replay.alloy"])
def test_alloy_never_gives_up_on_loki(repo: Path, name: str) -> None:
    text = (repo / "monitoring/alloy" / name).read_text(encoding="utf-8")
    endpoint = text.split("loki.write ")[1].split("endpoint {")[1].split("}")[0]
    assert re.search(r"^\s*max_backoff_retries\s*=\s*0$", endpoint, re.M)
    assert re.search(r'^\s*max_backoff_period\s*=\s*"30s"$', endpoint, re.M)


def test_compose_pins_images_and_binds_localhost(repo: Path) -> None:
    doc = yaml.safe_load(
        (repo / "monitoring/replay/docker-compose.yml").read_text(encoding="utf-8")
    )
    for name, svc in doc["services"].items():
        assert re.search(r":[\w.-]+@sha256:[0-9a-f]{64}$", svc["image"]), name
        for port in svc.get("ports", []):
            assert port.startswith("127.0.0.1:"), (name, port)


def test_alertmanager_receivers_are_local_and_tested(repo: Path) -> None:
    am = yaml.safe_load(
        (repo / "monitoring/alertmanager/alertmanager.yml").read_text(encoding="utf-8")
    )
    names = {r["name"] for r in am["receivers"]}
    for r in am["receivers"]:
        for w in r.get("webhook_configs", []):
            assert w["url"].startswith("http://127.0.0.1:8080/alerts/")
            assert w["send_resolved"] is True
    tests = yaml.safe_load(
        (repo / "monitoring/alertmanager/tests/routes.test.yml").read_text(encoding="utf-8")
    )
    covered = {r for t in tests["tests"] for r in t["receivers"]}
    assert covered == names


def test_collection_routes_repeat_soon_enough(repo: Path) -> None:
    # A new alert needs 5 quiet minutes, so a 5m repeat is due by then
    am = yaml.safe_load(
        (repo / "monitoring/alertmanager/alertmanager.yml").read_text(encoding="utf-8")
    )
    coll = [r for r in am["route"]["routes"] if r["receiver"] == "lab-webhook-collection"]
    assert len(coll) == 2
    for r in coll:
        assert seconds(r["repeat_interval"]) <= 5 * 60, r


def test_real_rules_load_and_every_rule_is_tested(repo: Path) -> None:
    rules = logqltest.load_rules([repo / "monitoring/loki/rules/collection-loss.rules.yml"])
    assert set(rules) == {"WindowsEventCollectionLost", "WindowsEventHostSilent"}
    assert "[5m]" in rules["WindowsEventCollectionLost"].expr
    tests = yaml.safe_load(
        (repo / "monitoring/loki/tests/collection-loss.rules.test.yml").read_text(encoding="utf-8")
    )
    tested = {c["alertname"] for t in tests["tests"] for c in t["alert_rule_test"]}
    assert tested == set(rules)
    for t in tests["tests"]:
        fires = [c for c in t["alert_rule_test"] if c.get("exp_alerts")]
        silent = [c for c in t["alert_rule_test"] if not c.get("exp_alerts")]
        assert fires or silent
    # every rule has at least one must-fire and one must-stay-silent case
    for name in rules:
        cases = [c for t in tests["tests"] for c in t["alert_rule_test"] if c["alertname"] == name]
        assert any(c.get("exp_alerts") for c in cases) and any(
            not c.get("exp_alerts") for c in cases
        )


@pytest.mark.parametrize(
    ("patch", "msg"),
    [
        ({"for": "1m"}, "non-zero 'for'"),
        ({"annotations": {"summary": "x"}}, "runbook"),
    ],
)
def test_load_rules_refuses(tmp_path: Path, patch: dict[str, object], msg: str) -> None:
    rule = {"alert": "A", "expr": "x", "annotations": {"summary": "s", "runbook": "r"}}
    rule.update(patch)
    p = tmp_path / "r.yml"
    p.write_text(yaml.safe_dump({"groups": [{"name": "g", "rules": [rule]}]}), encoding="utf-8")
    with pytest.raises(ValueError, match=msg):
        logqltest.load_rules([p])


def test_load_rules_refuses_duplicates(tmp_path: Path) -> None:
    rule = {"alert": "A", "expr": "x", "annotations": {"summary": "s", "runbook": "r"}}
    p = tmp_path / "r.yml"
    p.write_text(
        yaml.safe_dump({"groups": [{"name": "g", "rules": [rule, rule]}]}), encoding="utf-8"
    )
    with pytest.raises(ValueError, match="duplicate"):
        logqltest.load_rules([p])


def test_stream_values_inclusive_range() -> None:
    base = datetime(2026, 12, 20, tzinfo=UTC)
    vals = logqltest._stream_values(
        {"labels": {"event_id": "4768"}, "from": "0m", "to": "10m", "every": "30s"}, base
    )
    assert len(vals) == 21
    with pytest.raises(ValueError):
        logqltest._stream_values({"labels": {}, "from": "5m", "to": "1m", "every": "30s"}, base)


# --- webhook receiver -------------------------------------------------------------------


def _load_receiver(repo: Path) -> ModuleType:
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "receiver", repo / "monitoring/replay/webhook/receiver.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _post(url: str, data: bytes, ctype: str = "application/json") -> int:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, data=data, method="POST", headers={"Content-Type": ctype})  # noqa: S310
    try:
        with opener.open(req, timeout=5) as r:
            return int(r.status)
    except urllib.error.HTTPError as exc:
        return int(exc.code)


def test_webhook_receiver_answers_unknown_routes_with_a_body(repo: Path, tmp_path: Path) -> None:
    # An unread body makes Windows reset the socket, so the client could lose the 404
    mod = _load_receiver(repo)
    srv = mod.serve("127.0.0.1", 0, tmp_path / "rx.jsonl")
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        body = b"x" * 200_000
        for _ in range(20):
            assert _post(f"{base}/alerts/nowhere", body) == 404
            assert _post(f"{base}/nowhere", body) == 404
    finally:
        srv.shutdown()


def test_webhook_receiver_stores_and_rejects(repo: Path, tmp_path: Path) -> None:
    mod = _load_receiver(repo)
    srv = mod.serve("127.0.0.1", 0, tmp_path / "rx.jsonl")
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    try:
        ok = json.dumps({"alerts": [{"status": "firing", "labels": {"alertname": "X"}}]}).encode()
        assert _post(f"{base}/alerts/detections", ok) == 200
        assert _post(f"{base}/alerts/nowhere", ok) == 404
        assert _post(f"{base}/alerts/other", b"not json") == 400
        assert _post(f"{base}/alerts/other", json.dumps({"x": 1}).encode()) == 400
        assert _post(f"{base}/alerts/other", b"x" * 1_000_001) == 413
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"{base}/received", timeout=5) as r:
            got = json.loads(r.read())
        assert len(got) == 1 and got[0]["route"] == "detections"
        assert got[0]["received_at"].endswith("Z")
    finally:
        srv.shutdown()
