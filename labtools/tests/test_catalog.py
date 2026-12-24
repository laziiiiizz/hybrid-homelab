import subprocess
import sys
from pathlib import Path

import pytest

from hl_detect.engine import load_dir, run_scenario
from hl_detect.rules import RULES, SEVERITIES

ROOT = Path(__file__).resolve().parent.parent


def test_rule_ids_unique_and_valid() -> None:
    ids = [r.rule_id for r in RULES]
    assert len(ids) == len(set(ids))
    assert all(r.severity in SEVERITIES for r in RULES)


def test_every_rule_has_positive_and_negative_scenario() -> None:
    scenarios = load_dir(ROOT / "fixtures" / "scenarios")
    fired = {a.rule_id for s in scenarios for a in run_scenario(s).alerts}
    absent = {r for s in scenarios for r in s.absent_rules}
    for rule in RULES:
        assert rule.rule_id in fired, f"{rule.rule_id} has no positive scenario"
        assert rule.rule_id in absent, f"{rule.rule_id} has no negative scenario"


@pytest.mark.parametrize(
    "tool", ["make_fixtures.py", "make_identity_fixtures.py", "make_dr_fixtures.py"]
)
def test_fixtures_match_generator(tool: str) -> None:
    cmd = [sys.executable, "-I", str(ROOT / "tools" / tool), "--check"]
    res = subprocess.run(  # noqa: S603
        cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False
    )
    assert res.returncode == 0, res.stdout


def test_catalog_doc_is_current() -> None:
    cmd = [sys.executable, "-I", str(ROOT / "tools" / "make_catalog.py"), "--check"]
    res = subprocess.run(  # noqa: S603
        cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False
    )
    assert res.returncode == 0, res.stdout


def test_catalog_doc_lists_every_rule() -> None:
    doc = (ROOT / "docs" / "detection-catalog.md").read_text(encoding="utf-8")
    for rule in RULES:
        assert rule.rule_id in doc and rule.title in doc
