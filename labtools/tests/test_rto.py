"""HL-10: RTO validator, against records written by the real drill script (stubbed terraform)."""

from __future__ import annotations

import copy
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from hl_rto.validate import validate, validate_file

FX = Path(__file__).resolve().parent.parent / "fixtures" / "rto"


def _rec() -> dict[str, Any]:
    return json.loads((FX / "sample-pass.json").read_text(encoding="utf-8-sig"))


def _timed() -> dict[str, Any]:
    """The pass record with realistic minutes between steps."""
    rec = _rec()
    mins = [0, 1, 2, 9, 10, 41, 42, 45, 52]
    for step, m in zip(rec["steps"], mins, strict=True):
        step["at"] = f"2027-02-03T15:{m:02d}:00.000Z"
    for c in rec["checks"]:
        c["first_passed_at"] = "2027-02-03T15:50:00.000Z"
    return rec


def test_script_records_validate() -> None:
    assert validate_file(FX / "sample-pass.json").ok
    assert not validate_file(FX / "sample-dry-run.json").ok
    t = validate_file(FX / "sample-timeout.json")
    assert not t.ok and any("TIMEOUT" in p for p in t.problems)


def test_rto_is_destroy_start_to_all_checks() -> None:
    r = validate(_timed())
    assert r.ok and r.rto_s == 50 * 60
    assert r.phases_s == {"destroy": 420.0, "rebuild": 1860.0, "sync": 180.0, "checks": 420.0}
    assert r.summary().startswith("RTO 50 min 0 s")


def _set(path: list[Any], value: Any) -> Callable[[dict[str, Any]], None]:
    def f(rec: dict[str, Any]) -> None:
        node: Any = rec
        for k in path[:-1]:
            node = node[k]
        node[path[-1]] = value

    return f


@pytest.mark.parametrize(
    ("mutate", "expect"),
    [
        (_set(["change_approval"], ""), "approval"),
        (_set(["result"], "FAIL"), "not PASS"),
        (_set(["steps", 4, "at"], "2027-02-03T15:00:30.000Z"), "earlier"),
        (_set(["steps", 5, "ok"], False), "did not succeed"),
        (_set(["checks", 1, "passed"], False), "M2 did not pass"),
        (_set(["checks", 2, "first_passed_at"], "2027-02-03T15:44:00.000Z"), "before the sync"),
        (_set(["planned_destroy"], ["azurerm_linux_virtual_machine.linux"]), "outside the allowed"),
        (_set(["schema"], "other"), "not an hl-rto-drill"),
        (lambda r: r["checks"].pop(), "expected checks"),
        (lambda r: r["steps"].pop(1), "out of order"),
        (_set(["steps", 0, "at"], "2027-02-03 15:00"), "no UTC time"),
    ],
)
def test_bad_records_give_no_rto(mutate: Callable[[dict[str, Any]], None], expect: str) -> None:
    rec = copy.deepcopy(_timed())
    mutate(rec)
    r = validate(rec)
    assert not r.ok and r.rto_s is None
    assert any(expect in p for p in r.problems), r.problems


def test_unreadable_file(tmp_path: Path) -> None:
    p = tmp_path / "x.json"
    p.write_text("[1]", encoding="utf-8")
    assert not validate_file(p).ok
    p.write_text("{nope", encoding="utf-8")
    assert "cannot read" in validate_file(p).problems[0]
