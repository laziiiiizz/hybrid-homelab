"""Incident timeline: every stage evidenced in the complete exercise; each variant shows its gap."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from hl_bench import bench
from hl_evidence import bundle
from hl_ir import cli, exercise, timeline

START = datetime(2027, 1, 24, 15, 0, tzinfo=UTC)


def _make(tmp: Path, variant: str) -> tuple[Path, dict[str, object]]:
    out = tmp / variant
    inc = exercise.make(out, variant, START)
    return out, inc


def _build(out: Path, inc: dict[str, object]) -> timeline.Incident:
    decided = inc["decided_at"]
    assert isinstance(decided, str)
    return timeline.build(
        out,
        str(inc["member_sid"]),
        str(inc["group_sid"]),
        decided_at=timeline._t(decided),
        verified=bool(inc["verified"]),
    )


def test_complete_exercise_has_every_stage_and_no_gaps(tmp_path: Path) -> None:
    out, inc = _make(tmp_path, "complete")
    assert bundle.verify(out) == []
    t = _build(out, inc)
    assert [s.name for s in t.stages] == ["granted", "alerted", "decided", "removed", "verified"]
    assert t.gaps == []
    d = t.durations()
    assert d["time_to_detect_s"] == 64.0  # 1.5 s clock offset applied
    assert d["exposure_s"] == 41 * 60
    assert d["time_to_remove_after_decision_s"] == 11 * 60


@pytest.mark.parametrize(
    ("variant", "gap"),
    [
        ("no-removal", "removal not seen"),
        ("no-alert", "no detection alert"),
        ("skewed-clock", "alerted is earlier than granted"),
    ],
)
def test_variants_show_their_gap(tmp_path: Path, variant: str, gap: str) -> None:
    out, inc = _make(tmp_path, variant)
    t = _build(out, inc)
    assert any(gap in g for g in t.gaps), t.gaps


def test_missing_offset_and_unknown_member(tmp_path: Path) -> None:
    out, inc = _make(tmp_path, "complete")
    (out / "inputs" / "clock-offsets.csv").write_text(
        "peer,measured_at_utc,offset_s,delay_s,samples,error\n", encoding="utf-8"
    )
    t = timeline.build(out, str(inc["member_sid"]), str(inc["group_sid"]))
    assert any("not corrected" in g for g in t.gaps)
    assert any("no REVOKE decision" in g for g in t.gaps)
    assert any("not verified" in g for g in t.gaps)
    other = timeline.build(out, "S-1-5-21-9-9-9-1", str(inc["group_sid"]))
    assert any("no grant event" in g for g in other.gaps)


def test_render_and_cli(tmp_path: Path) -> None:
    assert cli.main(["exercise", "--out", str(tmp_path / "x"), "--variant", "complete"]) == 0
    incf = tmp_path / "x.incident.json"
    md = tmp_path / "t.md"
    assert (
        cli.main(
            [
                "timeline",
                "--bundle",
                str(tmp_path / "x"),
                "--incident",
                str(incf),
                "--markdown",
                str(md),
            ]
        )
        == 0
    )
    text = md.read_text(encoding="utf-8")
    assert "| granted |" in text and "T1098" in text and "none: every stage" in text
    assert "REVOKE for E1042" in text
    # tampering with the evidence stops the timeline
    (tmp_path / "x" / "inputs" / "webhook-received.jsonl").write_text("", encoding="utf-8")
    assert cli.main(["timeline", "--bundle", str(tmp_path / "x"), "--incident", str(incf)]) == 2
    with pytest.raises(FileExistsError):
        exercise.make(tmp_path / "x", "complete", START)
    with pytest.raises(ValueError):
        exercise.make(tmp_path / "y", "bogus", START)
    assert json.loads(incf.read_text(encoding="utf-8"))["synthetic"] is True


def test_identity_scale_benchmark_runs_small() -> None:
    res = bench.identity_scale(sizes=(20, 60), repeat=1)
    assert [r["people"] for r in res] == [20, 60]
    assert all(r["plan_steps"] > 0 and r["checks_s"] >= 0 for r in res)
    # timing is only worth reporting if the sync model still ends clean at that size
    assert all(r["rounds"] >= 1 and r["findings_after_converge"] == 0 for r in res)
    assert set(bench.environment()) == {"python", "machine", "system", "processor_count"}


def test_noise_is_not_mistaken_for_the_incident(tmp_path: Path) -> None:
    out, inc = _make(tmp_path, "complete")
    clean = _build(out, inc)
    member, group = str(inc["member_sid"]), str(inc["group_sid"])
    other_group = group.rsplit("-", 1)[0] + "-544"
    export = out / "inputs" / "loki-export.jsonl"
    early = START.replace(minute=0) - timedelta(minutes=30)
    noise = exercise._line(4732, 6999, early, {"MemberSid": member, "TargetSid": other_group})
    export.write_text(
        export.read_text(encoding="utf-8") + json.dumps(noise) + "\n", encoding="utf-8"
    )
    wh = out / "inputs" / "webhook-received.jsonl"
    first = json.loads(wh.read_text(encoding="utf-8").splitlines()[0])

    def delivery(status: str, at: datetime) -> str:
        d = json.loads(json.dumps(first))
        d["received_at"] = at.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        d["payload"]["alerts"][0]["status"] = status
        return json.dumps(d) + "\n"

    wh.write_text(
        delivery("resolved", early)
        + wh.read_text(encoding="utf-8")
        + delivery("firing", START + timedelta(hours=2)),
        encoding="utf-8",
    )
    noisy = _build(out, inc)
    assert noisy.at("granted") == clean.at("granted")
    assert noisy.at("alerted") == clean.at("alerted")
    assert noisy.durations() == clean.durations()


def test_failed_verification_and_ambiguous_offset_are_gaps(tmp_path: Path) -> None:
    out, inc = _make(tmp_path, "complete")
    offsets = out / "inputs" / "clock-offsets.csv"
    lines = offsets.read_text(encoding="utf-8").splitlines()
    offsets.write_text(
        "\n".join([*lines, lines[1].replace("dc01:123", "dc02:123")]) + "\n", encoding="utf-8"
    )
    res = timeline.build(out, str(inc["member_sid"]), str(inc["group_sid"]), verified=False)
    assert any("still lists the membership" in g for g in res.gaps)
    assert any("no clock offset" in g for g in res.gaps)
