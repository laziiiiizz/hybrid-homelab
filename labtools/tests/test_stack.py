"""Integration tests against the running replay stack (HL_REPLAY_STACK=1) and amtool in docker.

These prove the rule and routing tests can fail: each mutant of the rules or the routing must
be caught. The full HL-01 replay runs from the CLI (it needs a fresh stack).
"""

from __future__ import annotations

import os
import re
import shutil
from pathlib import Path

import pytest

from hl_replay import logqltest, routes

STACK = os.environ.get("HL_REPLAY_STACK") == "1"
LOKI = os.environ.get("HL_LOKI", "http://127.0.0.1:3100")
needs_stack = pytest.mark.skipif(not STACK, reason="set HL_REPLAY_STACK=1 with the replay stack up")
needs_amtool = pytest.mark.skipif(
    not (os.environ.get("HL_AMTOOL") or (shutil.which("docker") and STACK)),
    reason="needs HL_AMTOOL or docker with HL_REPLAY_STACK=1",
)


def _copy_loki(repo: Path, tmp: Path) -> Path:
    dst = tmp / "loki"
    shutil.copytree(repo / "monitoring/loki", dst)
    return dst


@needs_stack
def test_rule_tests_pass(repo: Path) -> None:
    res = logqltest.run_file(repo / "monitoring/loki/tests/collection-loss.rules.test.yml", LOKI)
    assert res and all(r.ok for r in res), [r for r in res if not r.ok]


@needs_stack
@pytest.mark.parametrize(
    ("old", "new"),
    [
        (
            'absent_over_time({source="windowsevent"}[5m])',
            'absent_over_time({source="windowsevent"}[4m])',
        ),
        (
            'absent_over_time({source="windowsevent"}[5m])',
            'absent_over_time({source="windowsevent"}[6m])',
        ),
        (
            'absent_over_time({source="windowsevent"}[5m])',
            'absent_over_time({source="windowsevent", event_id="4728"}[5m])',
        ),
        (
            'count_over_time({source="windowsevent"}[5m]))',
            'count_over_time({source="windowsevent"}[10m]))',
        ),
        (
            'count_over_time({source="windowsevent"}[1h])',
            'count_over_time({source="windowsevent"}[20m])',
        ),
    ],
)
def test_rule_mutants_are_caught(repo: Path, tmp_path: Path, old: str, new: str) -> None:
    d = _copy_loki(repo, tmp_path)
    rules = d / "rules/collection-loss.rules.yml"
    text = rules.read_text(encoding="utf-8")
    assert old in text
    rules.write_text(text.replace(old, new, 1), encoding="utf-8")
    res = logqltest.run_file(d / "tests/collection-loss.rules.test.yml", LOKI)
    assert any(not r.ok for r in res)


@needs_amtool
def test_routes_pass(repo: Path) -> None:
    res = routes.run_file(
        repo / "monitoring/alertmanager/tests/routes.test.yml", os.environ.get("HL_AMTOOL")
    )
    assert all(r.ok for r in res), [r for r in res if not r.ok]


@needs_amtool
@pytest.mark.parametrize(
    ("pattern", "repl"),
    [
        (r'alertname = "UnauthorizedAccessChange"', 'alertname =~ "Unauthorized.*"'),
        (r'category = "collection"', 'category = "collect"'),
        (r"receiver: lab-webhook-detections\n", "receiver: lab-webhook-other\n"),
    ],
)
def test_route_mutants_are_caught(repo: Path, tmp_path: Path, pattern: str, repl: str) -> None:
    d = tmp_path / "alertmanager"
    shutil.copytree(repo / "monitoring/alertmanager", d)
    cfg = d / "alertmanager.yml"
    text = cfg.read_text(encoding="utf-8")
    new = re.sub(pattern, repl, text, count=1)
    assert new != text
    cfg.write_text(new, encoding="utf-8")
    res = routes.run_file(d / "tests/routes.test.yml", os.environ.get("HL_AMTOOL"))
    assert any(not r.ok for r in res)
