import json
import shutil
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from hl_detect.errors import FixtureError
from hl_dr.backupset import check_retention, check_rpo, safe_rel, verify_set
from hl_dr.cli import main, run_dr

ROOT = Path(__file__).resolve().parent.parent
DR = ROOT / "fixtures" / "dr"
SC = json.loads((DR / "scenario.json").read_text(encoding="utf-8"))


def test_full_dr_scenario_passes() -> None:
    ok, lines = run_dr(DR)
    assert ok, "\n".join(lines)


@pytest.mark.parametrize("set_id", sorted(SC["expected_sets"]))
def test_each_set_verdict(set_id: str) -> None:
    rep = verify_set(DR / "sets" / set_id)
    expected = SC["expected_sets"][set_id]
    if not expected:
        assert rep.ok and rep.files_ok == 4
    else:
        assert all(any(e in p for p in rep.problems) for e in expected), rep.problems


@pytest.mark.parametrize("bad", ["/etc/passwd", "../x", "a/../../x", "a\\b", "", "~/x"])
def test_unsafe_paths_rejected(bad: str) -> None:
    with pytest.raises(FixtureError):
        safe_rel(bad)


def test_symlink_in_set_is_rejected(tmp_path: Path, symlink: Callable[[Path, Path], None]) -> None:
    work = tmp_path / "s"
    shutil.copytree(DR / "sets" / "set-2026-03-01", work)
    target = work / "config" / "audit-baseline.txt"
    real = tmp_path / "elsewhere.txt"
    real.write_bytes(target.read_bytes())
    target.unlink()
    symlink(target, real)
    assert any("not a regular file" in p for p in verify_set(work).problems)


def test_edited_file_after_hashing_is_caught(tmp_path: Path) -> None:
    work = tmp_path / "s"
    shutil.copytree(DR / "sets" / "set-2026-03-01", work)
    (work / "iac" / "state-snapshot.json").write_text(
        '{"synthetic": true, "resources": 4}\n', encoding="utf-8"
    )
    assert any("SHA-256 mismatch" in p for p in verify_set(work).problems)


def test_missing_control_files(tmp_path: Path) -> None:
    work = tmp_path / "s"
    shutil.copytree(DR / "sets" / "set-2026-03-01", work)
    (work / "SHA256SUMS").unlink()
    rep = verify_set(work)
    assert not rep.ok and "SHA256SUMS missing" in rep.problems[0]


def test_rpo_edges() -> None:
    rep = verify_set(DR / "sets" / "set-2026-03-01")
    assert rep.created_at is not None
    assert check_rpo(rep, rep.created_at + timedelta(hours=24), timedelta(hours=24)) == []
    assert check_rpo(rep, rep.created_at + timedelta(hours=24, seconds=1), timedelta(hours=24))
    assert "future" in check_rpo(rep, rep.created_at - timedelta(seconds=1), timedelta(hours=24))[0]


def test_retention_window() -> None:
    now = datetime(2026, 3, 1, 12, tzinfo=UTC)
    sets = [now - timedelta(days=i) for i in range(3)]
    assert check_retention(sets, now, 3) == []
    assert check_retention(sets[:2], now, 3) == ["no verified set for 2026-02-27"]


def test_failure_catalog_is_measurable() -> None:
    cat = json.loads((DR / "failure-scenarios.json").read_text(encoding="utf-8"))
    assert cat["status"] == "PROPOSED"
    ids = [s["id"] for s in cat["scenarios"]]
    assert len(ids) == len(set(ids)) >= 6
    for s in cat["scenarios"]:
        assert s["acceptance"] and s["evidence"]
        for a in s["acceptance"]:
            assert a["op"] in {"<=", ">=", "=="} and isinstance(a["threshold"], int)


def test_cli(capsys) -> None:  # type: ignore[no-untyped-def]
    assert main(["run", str(DR)]) == 0
    assert main(["verify-set", str(DR / "sets" / "set-2026-03-01")]) == 0
    assert main(["verify-set", str(DR / "sets" / "set-2026-02-27-tampered")]) == 1
    assert main(["run", str(DR / "nope")]) == 2


def test_forged_set_id_cannot_redirect_restore_check(tmp_path: Path) -> None:
    rep = verify_set(DR / "sets" / "set-2026-02-21-renamed")
    assert any("does not match folder" in p for p in rep.problems)


def test_empty_set_does_not_verify() -> None:
    rep = verify_set(DR / "sets" / "set-2026-02-22-empty")
    assert not rep.ok and rep.files_ok == 0


def test_uppercase_hex_from_get_filehash_is_accepted(tmp_path: Path) -> None:
    work = tmp_path / "set-2026-03-01"
    shutil.copytree(DR / "sets" / "set-2026-03-01", work)
    sums = work / "SHA256SUMS"
    sums.write_text(
        "".join(
            line.split("  ", 1)[0].upper() + "  " + line.split("  ", 1)[1]
            for line in sums.read_text(encoding="utf-8").splitlines(keepends=True)
        ),
        encoding="utf-8",
    )
    assert verify_set(work).ok


@pytest.mark.parametrize("bad", ["C:x", "file.txt:stream"])
def test_windows_colon_paths_rejected(bad: str) -> None:
    with pytest.raises(FixtureError):
        safe_rel(bad)


def test_malformed_manifest_entry_is_a_problem_not_a_crash(tmp_path: Path) -> None:
    work = tmp_path / "set-2026-03-01"
    shutil.copytree(DR / "sets" / "set-2026-03-01", work)
    m = json.loads((work / "manifest.json").read_text(encoding="utf-8"))
    m["files"].append("not-a-dict")
    m["files"][0]["bytes"] = True
    (work / "manifest.json").write_text(json.dumps(m), encoding="utf-8")
    rep = verify_set(work)
    assert sum("entry needs path" in p for p in rep.problems) == 2


def _restore(
    evidence_dir: Path | None,
    checks: list[dict],
    mandatory: frozenset[str],  # type: ignore[type-arg]
    files: list[dict] | None = None,
):  # type: ignore[type-arg,no-untyped-def]
    from hl_dr.restore import evaluate_restore

    rep = verify_set(DR / "sets" / "set-2026-03-01")
    rec = {
        "restore_id": "t",
        "started_at": "2026-03-01T10:00:00Z",
        "finished_at": "2026-03-01T10:30:00Z",
        "checks": checks,
    }
    return evaluate_restore(
        rec,
        list(rep.entries) if files is None else files,
        DR / "restored" / "rs-01-accepted",
        timedelta(hours=2),
        mandatory,
        evidence_dir,
    )


def test_restore_fails_closed_without_configuration() -> None:
    v = _restore(None, [], frozenset(), files=[])
    assert not v.accepted
    assert {"no mandatory checks configured", "source set lists no files"} <= set(v.reasons)


@pytest.mark.parametrize(
    "evidence", [" ", {"path": "auditpol.txt"}, {"path": "nope.txt", "sha256": "0" * 64}]
)
def test_restore_evidence_must_be_a_matching_file(evidence: object) -> None:
    check = {"name": "audit baseline reapplied", "passed": True, "evidence": evidence}
    v = _restore(
        DR / "evidence" / "rs-01-accepted", [check], frozenset({"audit baseline reapplied"})
    )
    assert not v.accepted and any("valid evidence" in r for r in v.reasons)
