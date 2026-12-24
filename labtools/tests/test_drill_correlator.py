"""The parts of the correlated drill and replay that need no running stack."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from hl_drill.plan import make_plan
from hl_replay.correlator import CorrelatorError, detect
from hl_replay.drill import OTHER_ACCOUNT, SERVICE_ACCOUNT, actors, audit_record
from hl_replay.replay import audit_export

START = datetime(2026, 12, 23, 9, 0, tzinfo=UTC)


def test_half_of_the_unapproved_changes_use_the_midpoint_account() -> None:
    changes = make_plan()["changes"]
    who = actors(changes)
    unapproved = [who[c["change_id"]] for c in changes if c["kind"] == "unauthorized"]
    assert (unapproved.count(OTHER_ACCOUNT), unapproved.count(SERVICE_ACCOUNT)) == (10, 10)
    assert {who[c["change_id"]] for c in changes if c["kind"] == "authorized"} == {SERVICE_ACCOUNT}


@pytest.mark.parametrize(
    ("event_id", "action"), [(4728, "add"), (4729, "remove"), (4757, "remove")]
)
def test_an_audit_record_approves_the_same_change(event_id: int, action: str) -> None:
    change = {
        "record_id": 7,
        "event_id": event_id,
        "target_sid": "S-1-5-1",
        "member_sid": "S-1-5-2",
    }
    record = audit_record(change, START)
    assert (record["action"], record["group"], record["member"]) == (action, "S-1-5-1", "S-1-5-2")
    assert record["event_time"] == "2026-12-23T09:00:00Z"
    assert record["decision_ref"]


def _fixture(**record: object) -> dict[str, object]:
    return {
        "records": [{"source_id": "a", "offset_s": 90, "note": "n", "synthetic": True, **record}]
    }


def test_audit_export_puts_real_times_on_the_fixture() -> None:
    out = audit_export(_fixture(), START, START + timedelta(minutes=5))
    assert out["records"] == [
        {
            "source_kind": "midpoint",
            "actor": "administrator",
            "source_id": "a",
            "event_time": "2026-12-23T09:01:30+00:00",
        }
    ]
    assert out["window"]["from"] < (START - timedelta(days=1)).isoformat()
    assert out["window"]["to"] == "2026-12-23T09:05:00+00:00"


def test_audit_export_refuses_a_record_not_marked_synthetic() -> None:
    with pytest.raises(ValueError, match="synthetic"):
        audit_export(_fixture(synthetic="yes"), START, START)


def _checkout(tmp_path: Path, body: str) -> Path:
    root = tmp_path / "checkout"
    (root / "evidence_pack").mkdir(parents=True)
    (root / "evidence_pack" / "__init__.py").touch()
    (root / "evidence_pack" / "detect.py").write_text(body, encoding="utf-8")
    return root


def test_detect_passes_the_audit_and_returns_the_counts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PYTHONPATH", "should-not-leak")
    root = _checkout(
        tmp_path,
        "import json, os, sys\n"
        "a = sys.argv\n"
        "audit = json.load(open(a[a.index('--audit') + 1], encoding='utf-8'))\n"
        "print(json.dumps({'seen': audit, 'args': a[1:], 'path': os.environ.get('PYTHONPATH')}))\n",
    )
    out = detect(root, ("http://loki", "http://am"), {"records": []}, "S-1-5-9", tmp_path)
    assert out["seen"] == {"records": []}
    assert out["path"] is None
    pairs = dict(zip(out["args"][::2], out["args"][1::2], strict=True))
    assert pairs["--loki"] == "http://loki"
    assert pairs["--alertmanager"] == "http://am"
    assert pairs["--service-account"] == "S-1-5-9"


def test_a_failed_correlator_run_is_never_read_as_no_findings(tmp_path: Path) -> None:
    root = _checkout(tmp_path, "import sys\nsys.exit('loki is down')\n")
    with pytest.raises(CorrelatorError, match="loki is down"):
        detect(root, ("l", "a"), {}, "S-1-5-9", tmp_path)
