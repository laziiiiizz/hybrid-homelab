import json
from pathlib import Path

import pytest

from hl_detect.engine import load_scenario, run_scenario
from hl_detect.errors import FixtureError

ROOT = Path(__file__).resolve().parent.parent
SCEN = sorted((ROOT / "fixtures" / "scenarios").glob("*.json"))
INVALID = sorted((ROOT / "fixtures" / "invalid").glob("*.json"))


def test_fixture_counts() -> None:
    assert len(SCEN) >= 22
    assert len(INVALID) >= 14


@pytest.mark.parametrize("path", SCEN, ids=lambda p: p.stem)
def test_scenario_expectations(path: Path) -> None:
    res = run_scenario(load_scenario(path))
    assert res.passed, res.problems


@pytest.mark.parametrize("path", INVALID, ids=lambda p: p.stem)
def test_invalid_fixture_rejected(path: Path) -> None:
    expected = json.loads(path.read_text(encoding="utf-8"))["_expect_error"]
    with pytest.raises(FixtureError, match=expected):
        load_scenario(path)
