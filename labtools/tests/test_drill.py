"""HL-07 measurement: Wilson intervals, percentiles, scoring, offset correction, plan shape."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from hl_drill import cli
from hl_drill.plan import make_plan
from hl_drill.score import render, score
from hl_drill.stats import percentile, wilson

T0 = datetime(2027, 1, 24, 15, 0, tzinfo=UTC)


def iso(t: datetime) -> str:
    return t.isoformat().replace("+00:00", "Z")


def test_wilson_upper_bound_for_zero_misses_in_20_is_about_16_percent() -> None:
    lo, hi = wilson(0, 20)
    assert lo == 0.0 and round(hi, 3) == 0.161
    lo, hi = wilson(20, 20)
    assert round(lo, 3) == 0.839 and hi == 1.0
    lo, hi = wilson(5, 20)
    assert lo < 0.25 < hi
    for bad in ((1, 0), (-1, 5), (6, 5)):
        with pytest.raises(ValueError):
            wilson(*bad)


def test_percentile_nearest_rank() -> None:
    vals = [float(x) for x in range(1, 21)]
    assert percentile(vals, 50) == 10
    assert percentile(vals, 95) == 19
    assert percentile(vals, 100) == 20
    assert percentile([7.0], 95) == 7.0
    assert percentile([1.0, 2.0, 3.0, 4.0, 5.0], 50) == 3  # rank 2.5 rounds up, not to even
    with pytest.raises(ValueError):
        percentile([], 50)
    with pytest.raises(ValueError):
        percentile([1.0], 0)


def test_plan_shape_and_determinism() -> None:
    a, b = make_plan(), make_plan()
    assert a == b
    kinds = [c["kind"] for c in a["changes"]]
    assert kinds.count("authorized") == 20 and kinds.count("unauthorized") == 20
    assert len({c["record_id"] for c in a["changes"]}) == 40
    assert len(a["approvals"]) == 20
    assert all(c["expect_alert"] == (c["kind"] == "unauthorized") for c in a["changes"])
    assert make_plan(seed=1) != a
    with pytest.raises(ValueError):
        make_plan(0, 5)


def _record(n_auth: int = 3, n_unauth: int = 3) -> dict[str, Any]:
    plan = make_plan(n_auth, n_unauth, spacing_s=60)
    changes = [
        dict(c, time_created=iso(T0 + timedelta(seconds=c["offset_s"]))) for c in plan["changes"]
    ]
    return {
        "schema": "hl-drill-record/1",
        "drill_id": "t",
        "changes": changes,
        "collection_loss_stop_at": iso(T0 + timedelta(hours=1)),
        "collection_loss_window_s": [300, 420],
    }


def _alert(
    c: dict[str, Any], delay_s: float, by: str = "record", status: str = "firing"
) -> dict[str, Any]:
    lab = {"alertname": "UnauthorizedAccessChange", "verdict": "UNAUTHORIZED_ACTOR"}
    if by == "record":
        lab["event_record_id"] = str(c["record_id"])
    else:
        lab.update(member_sid=c["member_sid"], target_sid=c["target_sid"])
    t = datetime.fromisoformat(c["time_created"].replace("Z", "+00:00")) + timedelta(
        seconds=delay_s
    )
    return {"received_at": iso(t), "status": status, "labels": lab}


def _loss(rec: dict[str, Any], after_s: float) -> dict[str, Any]:
    t = datetime.fromisoformat(rec["collection_loss_stop_at"].replace("Z", "+00:00")) + timedelta(
        seconds=after_s
    )
    return {
        "received_at": iso(t),
        "status": "firing",
        "labels": {"alertname": "WindowsEventCollectionLost"},
    }


def _perfect(rec: dict[str, Any]) -> list[dict[str, Any]]:
    out = [
        _alert(c, 60 + i)
        for i, c in enumerate(c for c in rec["changes"] if c["kind"] == "unauthorized")
    ]
    return [*out, _loss(rec, 330)]


def test_perfect_drill_passes() -> None:
    rec = _record()
    s = score(rec, _perfect(rec), offset_s=0.0).summary()
    assert s["acceptance"] is True
    assert s["missed_unauthorized"] == "0/3" and s["false_alerts_on_authorized"] == "0/3"
    assert s["latency_s"] == {"n": 3, "median": 61.0, "p95": 62.0, "max": 62.0}
    assert s["collection_loss_alert_s"] == 330.0


def test_miss_false_alert_and_unmatched() -> None:
    rec = _record()
    unauth = [c for c in rec["changes"] if c["kind"] == "unauthorized"]
    auth = [c for c in rec["changes"] if c["kind"] == "authorized"]
    dels = [
        _alert(unauth[0], 30),
        _alert(unauth[1], 30, by="pair"),
        _alert(auth[0], 30),
        _loss(rec, 330),
        {
            "received_at": iso(T0),
            "status": "firing",
            "labels": {"alertname": "UnauthorizedAccessChange", "event_record_id": "999"},
        },
    ]
    sc = score(rec, dels, 0.0)
    assert sc.misses == [unauth[2]["change_id"]]
    assert sc.false_alerts == [auth[0]["change_id"]]
    assert len(sc.unmatched_alerts) == 1
    assert sc.summary()["acceptance"] is False


def test_an_alert_for_another_event_is_not_credited_to_a_change() -> None:
    rec = _record()
    change = next(c for c in rec["changes"] if c["kind"] == "unauthorized")
    other = _alert(change, 30)
    other["labels"] |= {
        "event_record_id": "999",
        "member_sid": change["member_sid"],
        "target_sid": change["target_sid"],
    }
    sc = score(rec, [other, _loss(rec, 330)], 0.0)
    assert change["change_id"] in sc.misses
    assert len(sc.unmatched_alerts) == 1


def test_an_alert_without_a_record_number_needs_a_unique_pair() -> None:
    rec = _record()
    first, second = [c for c in rec["changes"] if c["kind"] == "unauthorized"][:2]
    second["member_sid"], second["target_sid"] = first["member_sid"], first["target_sid"]
    sc = score(rec, [_alert(first, 30, by="pair"), _loss(rec, 330)], 0.0)
    assert {first["change_id"], second["change_id"]} <= set(sc.misses)
    assert len(sc.unmatched_alerts) == 1


def test_resolved_and_duplicate_deliveries() -> None:
    rec = _record()
    c = next(c for c in rec["changes"] if c["kind"] == "unauthorized")
    dels = [*_perfect(rec), _alert(c, 500), _alert(c, 10, status="resolved")]
    sc = score(rec, dels, 0.0)
    assert sc.latencies_s[c["change_id"]] == 60  # first firing delivery counts, resolved ignored


def test_clock_offset_correction() -> None:
    rec = _record()
    # DC clock 20 s ahead of LNX01: true latency is 20 s longer than the raw difference
    s = score(rec, _perfect(rec), offset_s=20.0).summary()
    assert s["latency_s"]["median"] == 81.0
    raw = score(rec, _perfect(rec), offset_s=None).summary()
    assert raw["latency_clock_corrected"] is False and raw["acceptance"] is False
    neg = score(rec, _perfect(rec), offset_s=-120.0)
    assert any("before the event" in p for p in neg.problems)


@pytest.mark.parametrize(
    ("after", "inside"), [(299, False), (300, True), (420, True), (421, False)]
)
def test_collection_loss_window_edges(after: float, inside: bool) -> None:
    rec = _record()
    dels = [d for d in _perfect(rec) if d["labels"]["alertname"] != "WindowsEventCollectionLost"]
    s = score(rec, [*dels, _loss(rec, after)], 0.0).summary()
    assert s["collection_loss_in_window"] is inside
    assert s["acceptance"] is inside


def test_collection_loss_before_stop_does_not_count() -> None:
    rec = _record()
    dels = [d for d in _perfect(rec) if d["labels"]["alertname"] != "WindowsEventCollectionLost"]
    sc = score(rec, [*dels, _loss(rec, -60)], 0.0)
    assert sc.collection_loss_s is None and any(
        "no collection-loss alert" in p for p in sc.problems
    )


def test_p95_target() -> None:
    rec = _record(3, 20)
    unauth = [c for c in rec["changes"] if c["kind"] == "unauthorized"]
    dels = [_alert(c, 60 if i < 18 else 400) for i, c in enumerate(unauth)] + [_loss(rec, 330)]
    s = score(rec, dels, 0.0).summary()
    assert (
        s["latency_s"]["p95"] == 400 and s["p95_under_5_min"] is False and s["acceptance"] is False
    )


def test_bad_records() -> None:
    with pytest.raises(ValueError):
        score({"schema": "x"}, [], 0.0)
    rec = _record()
    rec["changes"] = [c for c in rec["changes"] if c["kind"] == "authorized"]
    with pytest.raises(ValueError):
        score(rec, [], 0.0)
    rec = _record()
    del rec["changes"][0]["time_created"]
    del rec["collection_loss_stop_at"]
    sc = score(rec, [], 0.0)
    assert any("no time_created" in p for p in sc.problems)
    assert any("not recorded" in p for p in sc.problems)


def test_render_labels_offline_runs() -> None:
    rec = _record()
    md = render(score(rec, _perfect(rec), 0.0).summary(), "t", live=False)
    assert "OFFLINE replay" in md and "16%" in md
    assert "LIVE drill" in render(score(rec, _perfect(rec), 0.0).summary(), "t", live=True)


def test_cli_plan_and_score(tmp_path: Path) -> None:
    assert (
        cli.main(
            ["plan", "--out", str(tmp_path / "p.json"), "--authorized", "2", "--unauthorized", "2"]
        )
        == 0
    )
    rec = _record()
    (tmp_path / "r.json").write_text(json.dumps(rec), encoding="utf-8")
    lines = []
    for d in _perfect(rec):
        lines.append(
            json.dumps(
                {
                    "received_at": d["received_at"],
                    "route": "x",
                    "payload": {"alerts": [{"status": d["status"], "labels": d["labels"]}]},
                }
            )
        )
    (tmp_path / "rx.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
    bundle = tmp_path / "b" / "inputs"
    bundle.mkdir(parents=True)
    (bundle / "clock-offsets.csv").write_text(
        "peer,measured_at_utc,offset_s,delay_s,samples,error\n"
        "dc01:123,2027-01-24T14:00:00Z,0.250000,0.001,5,\n",
        encoding="utf-8",
    )
    args = [
        "score",
        "--record",
        str(tmp_path / "r.json"),
        "--deliveries",
        str(tmp_path / "rx.jsonl"),
    ]
    assert (
        cli.main(
            [*args, "--evidence-bundle", str(tmp_path / "b"), "--json", str(tmp_path / "s.json")]
        )
        == 0
    )
    assert (
        json.loads((tmp_path / "s.json").read_text(encoding="utf-8"))["latency_s"]["median"]
        == 61.25
    )
    assert cli.main(args) == 1  # no offset: not acceptance
    (tmp_path / "bad.json").write_text("{}", encoding="utf-8")
    assert (
        cli.main(
            [
                "score",
                "--record",
                str(tmp_path / "bad.json"),
                "--deliveries",
                str(tmp_path / "rx.jsonl"),
            ]
        )
        == 2
    )


def test_offline_drill_evidence_scores(root: Path) -> None:
    ev = root.parent / "handoff-v0.4" / "evidence" / "offline-drill"
    if not ev.is_dir():
        ev = root.parent / "evidence" / "offline-drill"
    if not ev.is_dir():
        pytest.skip("offline drill evidence not present")
    rec = json.loads((ev / "drill-record.json").read_text(encoding="utf-8"))
    s = score(rec, cli.load_deliveries(ev / "received.jsonl"), 0.0).summary()
    assert s["acceptance"] is True and s["missed_unauthorized"] == "0/20"
