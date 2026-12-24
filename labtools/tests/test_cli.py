from pathlib import Path

from hl_detect.cli import main

ROOT = Path(__file__).resolve().parent.parent


def test_run_passes(capsys) -> None:  # type: ignore[no-untyped-def]
    assert main(["run", str(ROOT / "fixtures" / "scenarios")]) == 0
    assert "scenarios passed" in capsys.readouterr().out


def test_validate_rejects_invalid_dir() -> None:
    assert main(["validate", str(ROOT / "fixtures" / "invalid")]) == 2


def test_catalog_lists_rules(capsys) -> None:  # type: ignore[no-untyped-def]
    assert main(["catalog"]) == 0
    assert "HL-DET-010" in capsys.readouterr().out
