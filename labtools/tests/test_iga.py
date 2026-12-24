"""Identity governance checks against the identity design: every check fires on a planted defect and
stays silent on the clean directory."""

from __future__ import annotations

import csv
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from hl_iga import adproof, checks, data, membership, proof

FX = Path(__file__).resolve().parent.parent / "fixtures" / "iga"


def world(d: Path, ad: str = "ad.csv") -> checks.World:
    cols = data.load_columns(d / "columns.json")
    return checks.World(
        data.load_hr(d / "hr.csv", cols),
        data.load_ad(d / ad, cols),
        data.load_config(d / "config.json"),
    )


def triples(found: list[checks.Finding]) -> list[list[str]]:
    return sorted([f.check, f.subject, f.severity] for f in found)


def expected(d: Path) -> list[list[str]]:
    return sorted(
        json.loads((d / "expected-findings.json").read_text(encoding="utf-8"))["findings"]
    )


def test_clean_directory_is_silent() -> None:
    assert checks.run_all(world(FX / "clean")) == []


def test_defects_match_hand_written_expectation() -> None:
    assert triples(checks.run_all(world(FX / "defects"))) == expected(FX / "defects")


def test_every_check_has_a_firing_and_a_silent_case() -> None:
    fired = {c for c, _, _ in expected(FX / "defects")}
    assert fired == set(checks.CHECKS)
    clean = world(FX / "clean")
    for fn in checks.CHECKS.values():
        assert fn(clean) == []


def test_only_filter() -> None:
    got = checks.run_all(world(FX / "defects"), only=["PA-03"])
    assert triples(got) == [["PA-03", "E1002", "critical"]]


def test_midpoint_mode_leaves_payment_titles_to_midpoint(tmp_path: Path) -> None:
    w = world(FX / "midpoint")
    assert checks.run_all(w) == []
    d = tmp_path / "mp"
    shutil.copytree(FX / "midpoint", d)
    rows = list(csv.DictReader((d / "ad.csv").open(encoding="utf-8")))
    for r in rows:
        if r["SamAccountName"] == "E1003":  # analyst granted approve by midPoint: allowed
            r["MemberOf"] = "GG-Finance;Payments-Approve"
        if r["SamAccountName"] == "E1040":  # leaver keeps a midPoint-owned group
            r["MemberOf"] = "VPN-Users;Payments-Initiate"
    with (d / "ad.csv").open("w", newline="", encoding="utf-8") as fh:
        wr = csv.DictWriter(fh, fieldnames=list(rows[0]), lineterminator="\n")
        wr.writeheader()
        wr.writerows(rows)
    got = triples(checks.run_all(world(d)))
    # not a managed group for LC-03 in MidPoint mode, but still inactive access
    assert got == [["PA-02", "E1040", "critical"], ["PA-05", "E1040", "high"]]


def test_column_map_reads_renamed_headers(tmp_path: Path) -> None:
    d = tmp_path / "renamed"
    shutil.copytree(FX / "defects", d)
    for name, old, new in (
        ("hr.csv", "EmployeeID", "employee_number"),
        ("ad.csv", "MemberOf", "groups"),
    ):
        text = (d / name).read_text(encoding="utf-8")
        (d / name).write_text(text.replace(old, new, 1), encoding="utf-8")
    (d / "columns.json").write_text(
        json.dumps({"hr": {"employee_id": "employee_number"}, "ad": {"groups": "groups"}}),
        encoding="utf-8",
    )
    assert triples(checks.run_all(world(d))) == expected(FX / "defects")


@pytest.mark.parametrize(
    ("file", "edit", "msg"),
    [
        ("columns.json", lambda t: json.dumps({"hr": {"salary": "x"}}), "unknown fields"),
        ("columns.json", lambda t: json.dumps({"payroll": {}}), "unknown section"),
        ("config.json", lambda t: json.dumps({"payment_group_owner": "Nobody"}), "HR or MidPoint"),
        ("config.json", lambda t: json.dumps({"bogus": 1}), "unknown key"),
        ("hr.csv", lambda t: t.replace("EmployeeID", "Emp", 1), "missing columns"),
        ("hr.csv", lambda t: t + t.splitlines()[1] + "\n", "duplicate employee"),
        ("hr.csv", lambda t: t.replace(",Active,", ",Retired,", 1), "Active or Terminated"),
        ("ad.csv", lambda t: t.replace(",True,", ",maybe,", 1), "not a boolean"),
        ("ad.csv", lambda t: t + t.splitlines()[1] + "\n", "duplicate account"),
    ],
)
def test_bad_inputs_are_refused(tmp_path: Path, file: str, edit, msg: str) -> None:  # type: ignore[no-untyped-def]
    d = tmp_path / "bad"
    shutil.copytree(FX / "clean", d)
    p = d / file
    p.write_text(edit(p.read_text(encoding="utf-8") if p.exists() else ""), encoding="utf-8")
    with pytest.raises(data.DataError, match=msg):
        world(d)


def test_dn_to_ou_path() -> None:
    assert (
        data.dn_to_ou_path("CN=E1001,OU=Finance,OU=Users,OU=Corp,DC=corp,DC=lab")
        == "Corp/Users/Finance"
    )
    assert (
        data.dn_to_ou_path("CN=Ortiz\\, Dana,OU=IT,OU=Users,OU=Corp,DC=corp,DC=lab")
        == "Corp/Users/IT"
    )
    assert data.dn_to_ou_path("CN=x,CN=Users,DC=corp,DC=lab") == ""


def _snap(d: Path, name: str) -> list[data.Account]:
    return data.load_ad(d / name, data.DEFAULT_COLUMNS)


def test_proof_good_is_silent_and_bad_matches() -> None:
    for name in ("proof-good", "proof-bad"):
        d = FX / name
        cfg = data.load_config(d / "config.json")
        found = proof.rv01_revocations(
            data.load_decisions(d / "decisions.csv", data.DEFAULT_COLUMNS),
            _snap(d, "ad-before.csv"),
            _snap(d, "ad-after.csv"),
        )
        found += proof.rv02_repeat_stability(
            cfg, _snap(d, "ad-after.csv"), [_snap(d, "ad-repeat1.csv"), _snap(d, "ad-repeat2.csv")]
        )
        if name == "proof-good":
            assert found == []
        else:
            assert triples(found) == expected(d)


def test_conflicting_decisions_and_hr_mode_repeat() -> None:
    d = FX / "proof-good"
    decs = [
        data.Decision("E1003", "Payments-Approve", "REVOKE"),
        data.Decision("e1003", "Payments-Approve", "KEEP"),
    ]
    found = proof.rv01_revocations(decs, _snap(d, "ad-before.csv"), _snap(d, "ad-after.csv"))
    assert any("conflicting" in f.detail for f in found)
    assert (
        proof.rv02_repeat_stability(
            data.Config(), _snap(d, "ad-after.csv"), [_snap(d, "ad-before.csv")]
        )
        == []
    )


def test_repeat_sync_removal_is_reported() -> None:
    d = FX / "proof-good"
    cfg = data.load_config(d / "config.json")
    after, before = _snap(d, "ad-after.csv"), _snap(d, "ad-before.csv")
    stripped = [
        data.Account(
            a.sam, a.employee_id, a.enabled, a.dn, a.manager_sam, a.groups - {"Payments-Approve"}
        )
        for a in after
    ]
    found = proof.rv02_repeat_stability(cfg, after, [stripped])
    assert triples(found) == [["RV-02", "E1002", "high"]]
    assert before  # before-snapshot loads


def test_membership_checks() -> None:
    clean, bad = world(FX / "clean"), world(FX / "defects")
    for cid in membership.IDS:
        assert membership.check(clean, cid) == []
    assert {f.subject for f in membership.check(bad, "M1")} == {"E1011", "E1012", "E1041"}
    assert {f.subject for f in membership.check(bad, "M2")} == {"E1002", "E1040"}
    assert membership.check(bad, "M3") == []
    assert {f.subject for f in membership.check(bad, "M4")} == {"E1003", "E1020", "E1021"}
    mp = world(FX / "midpoint")
    with pytest.raises(ValueError, match="midPoint"):
        membership.check(mp, "M3")
    assert membership.check(mp, "M3", expected={"E1002"}) == []
    assert {f.subject for f in membership.check(mp, "M3", expected={"E1002", "E1050"})} == {"e1050"}
    with pytest.raises(ValueError):
        membership.check(clean, "M9")


def test_adproof_sample_verifies_and_tampering_fails(tmp_path: Path) -> None:
    assert adproof.verify(FX / "adproof") == []
    d = tmp_path / "ap"
    shutil.copytree(FX / "adproof", d)
    (d / "inputs" / "decisions.csv").write_text(
        "Member,Group,Decision\nE1003,Payments-Approve,KEEP\n", encoding="utf-8"
    )
    (d / "inputs" / "campaign.json").unlink()
    problems = adproof.verify(d)
    assert "missing inputs/campaign.json" in problems
    assert any("decisions.csv hash mismatch" in p for p in problems)


def test_adproof_accepts_binary_mode_sums(tmp_path: Path) -> None:
    d = tmp_path / "ap"
    shutil.copytree(FX / "adproof", d)
    sums = d / "SHA256SUMS"
    sums.write_text(sums.read_text(encoding="utf-8").replace("  ", " *"), encoding="utf-8")
    assert adproof.verify(d) == []
    assert hashlib.sha256(sums.read_bytes()).hexdigest()


def _cli(*args: str) -> int:
    root = Path(__file__).resolve().parent.parent
    return subprocess.run(  # noqa: S603
        [sys.executable, "-m", "hl_iga", *args],
        cwd=root,
        capture_output=True,
        env={"PYTHONPATH": str(root / "src")},
        check=False,
    ).returncode


def test_cli_exit_codes() -> None:
    assert _cli("check", str(FX / "clean")) == 0
    assert _cli("check", str(FX / "defects")) == 1
    assert _cli("proof", str(FX / "proof-bad")) == 1
    assert _cli("membership-check", "M1", str(FX / "clean")) == 0
    assert _cli("membership-check", "M2", str(FX / "midpoint")) == 2
    assert _cli("adproof-verify", str(FX / "adproof")) == 0
    assert _cli("check", str(FX / "nonexistent")) == 2


def test_fixture_generator_is_current() -> None:
    root = Path(__file__).resolve().parent.parent
    res = subprocess.run(  # noqa: S603
        [sys.executable, str(root / "tools/make_iga_fixtures.py"), "--check"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    assert res.returncode == 0, res.stdout
