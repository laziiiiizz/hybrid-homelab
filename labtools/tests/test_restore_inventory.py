"""Independent exact restored-payload inventory regressions (synthetic only)."""

import shutil
import tempfile
import unittest
from pathlib import Path

from hl_dr.cli import run_dr

FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "dr"


class RestoreInventoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.scenario = Path(self.temp.name) / "dr"
        shutil.copytree(FIXTURES, self.scenario)
        self.restored = self.scenario / "restored" / "rs-01-accepted"

    def test_unchanged_scenario_passes(self) -> None:
        ok, lines = run_dr(self.scenario)
        self.assertTrue(ok, "\n".join(lines))

    def test_extra_file_refuses_restore(self) -> None:
        (self.restored / "unexpected.txt").write_text("synthetic stale data", encoding="utf-8")
        ok, lines = run_dr(self.scenario)
        self.assertFalse(ok)
        self.assertTrue(
            any(
                "rs-01-accepted: REJECTED" in line
                and "unexpected.txt" in line
                and "not in backup" in line
                for line in lines
            ),
            "\n".join(lines),
        )

    def test_nested_extra_file_refuses_restore(self) -> None:
        extra = self.restored / "stale"
        extra.mkdir()
        (extra / "old.txt").write_text("synthetic stale data", encoding="utf-8")
        ok, lines = run_dr(self.scenario)
        self.assertFalse(ok)
        self.assertTrue(
            any("rs-01-accepted: REJECTED" in line and "stale/old.txt" in line for line in lines),
            "\n".join(lines),
        )

    def test_empty_directory_does_not_change_payload(self) -> None:
        (self.restored / "empty").mkdir()
        ok, lines = run_dr(self.scenario)
        self.assertTrue(ok, "\n".join(lines))

    def test_unlisted_symlink_refuses_restore(self) -> None:
        target = Path(self.temp.name) / "synthetic-target.txt"
        target.write_text("outside synthetic restore", encoding="utf-8")
        try:
            (self.restored / "unexpected-link").symlink_to(target)
        except OSError as exc:
            self.skipTest(f"symlink creation unavailable: {exc}")
        ok, lines = run_dr(self.scenario)
        self.assertFalse(ok)
        self.assertTrue(
            any("rs-01-accepted: REJECTED" in line and "unexpected-link" in line for line in lines),
            "\n".join(lines),
        )
