"""Generated fixtures must be byte-identical on Windows and Linux."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_generators_fix_the_line_ending() -> None:
    generators = sorted((ROOT / "tools").glob("make*fixtures.py"))
    assert len(generators) == 4
    for path in generators:
        calls = re.findall(r"\.write_text\([^\n]*", path.read_text(encoding="utf-8"))
        assert calls
        assert all('newline="\\n"' in c for c in calls), path.name


def test_hashed_fixtures_hold_no_carriage_returns() -> None:
    listed = [p.parent for p in (ROOT / "fixtures").rglob("SHA256SUMS")]
    assert len(listed) >= 10
    for folder in listed:
        for p in folder.rglob("*"):
            assert not p.is_file() or b"\r" not in p.read_bytes(), p
