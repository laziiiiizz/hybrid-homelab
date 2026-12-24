"""RS checks for a Recycle Bin restore: silent on a good restore, one must-fire case per check."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from hl_iga import cli, data, restore

CLEAN = Path(__file__).resolve().parents[1] / "fixtures" / "iga" / "clean"


def _ad() -> list[data.Account]:
    return data.load_ad(CLEAN / "ad.csv", data.load_columns(None))


def _people() -> list[data.Person]:
    return data.load_hr(CLEAN / "hr.csv", data.load_columns(None))


def _swap(accts: list[data.Account], sam: str, **changes: object) -> list[data.Account]:
    out = []
    for a in accts:
        out.append(data.Account(**{**a.__dict__, **changes}) if a.sam == sam else a)
    return out


def _codes(found: list[restore.Finding]) -> list[str]:
    return [f.check for f in found]


def test_good_restore_is_silent() -> None:
    before = _ad()
    deleted = [a for a in before if a.sam != "E1001"]
    assert restore.check(["E1001"], before, list(reversed(before)), deleted, _people()) == []


def test_each_defect_fires() -> None:
    before = _ad()
    assert _codes(restore.check(["E1001"], before, [a for a in before if a.sam != "E1001"])) == [
        "RS-01"
    ]
    assert _codes(restore.check(["NOPE"], before, before)) == ["RS-01"]
    assert _codes(restore.check(["E1001"], before, _swap(before, "E1001", enabled=False))) == [
        "RS-02"
    ]
    moved = _swap(before, "E1001", dn="CN=E1001,OU=Disabled,OU=Corp,DC=corp,DC=lab")
    assert _codes(restore.check(["E1001"], before, moved)) == ["RS-02"]
    assert _codes(restore.check(["E1001"], before, _swap(before, "E1001", manager_sam="E9"))) == [
        "RS-02"
    ]
    lost = _swap(before, "E1001", groups=frozenset({"GG-Finance"}))
    found = restore.check(["E1001"], before, lost)
    assert _codes(found) == ["RS-03"] and "Payments-Initiate" in found[0].detail
    extra = _swap(
        before, "E1001", groups=frozenset({"GG-Finance", "Payments-Initiate", "Domain Admins"})
    )
    found = restore.check(["E1001"], before, extra)
    assert _codes(found) == ["RS-03"] and found[0].severity == "critical"
    # someone else changed while the restore ran
    other = _swap(before, "E1002", enabled=False)
    assert restore.check(["E1001"], before, other) == [
        restore.Finding("RS-04", "e1002", "high", "another account changed during the restore")
    ]
    assert _codes(restore.check(["E1001"], before, before, deleted=before)) == ["RS-05"]


def test_restoring_a_leaver_fires_rs06() -> None:
    people = [
        data.Person(**{**p.__dict__, "active": False}) if p.employee_id == "E1001" else p
        for p in _people()
    ]
    assert _codes(restore.check(["E1001"], _ad(), _ad(), None, people)) == ["RS-06"]


def test_cli_restore_check(tmp_path: Path) -> None:
    d = tmp_path / "rs"
    d.mkdir()
    shutil.copy(CLEAN / "ad.csv", d / "ad-before.csv")
    shutil.copy(CLEAN / "ad.csv", d / "ad-after.csv")
    shutil.copy(CLEAN / "hr.csv", d / "hr.csv")
    lines = (CLEAN / "ad.csv").read_text(encoding="utf-8").splitlines()
    (d / "ad-deleted.csv").write_text(
        "\n".join(x for x in lines if not x.startswith("E1001,")) + "\n", encoding="utf-8"
    )
    assert cli.main(["restore-check", str(d), "--sam", "E1001"]) == 0
    (d / "ad-after.csv").write_text(
        "\n".join(x for x in lines if not x.startswith("E1001,")) + "\n", encoding="utf-8"
    )
    assert cli.main(["restore-check", str(d), "--sam", "E1001", "--json"]) == 1
    (d / "ad-before.csv").unlink()
    assert cli.main(["restore-check", str(d), "--sam", "E1001"]) == 2


def test_finding_format_is_the_shared_one(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    d = tmp_path / "rs"
    d.mkdir()
    shutil.copy(CLEAN / "ad.csv", d / "ad-before.csv")
    (d / "ad-after.csv").write_text(
        (CLEAN / "ad.csv").read_text(encoding="utf-8").replace("Payments-Initiate", ""),
        encoding="utf-8",
    )
    assert cli.main(["restore-check", str(d), "--sam", "E1001", "--json"]) == 1
    rows = json.loads(capsys.readouterr().out)
    assert set(rows[0]) == {"check", "subject", "severity", "detail"}
