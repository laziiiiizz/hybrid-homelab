import csv
import shutil
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from hl_detect.errors import FixtureError
from hl_identity.checks import CHECKS, run_checks
from hl_identity.cli import main
from hl_identity.review import generate, parse_completed, to_csv, validate
from hl_identity.revocation import Revocation, Snapshot, Verdict, verify
from hl_identity.scenario import load

ROOT = Path(__file__).resolve().parent.parent
FIX = ROOT / "fixtures" / "identity"
DOM = "S-1-5-21-1111111111-2222222222-3333333333"
NOW = datetime(2026, 3, 2, 9, 0, tzinfo=UTC)


@pytest.fixture(scope="module")
def sc():  # type: ignore[no-untyped-def]
    return load(FIX)


def test_findings_match_hand_written_expectation(sc) -> None:  # type: ignore[no-untyped-def]
    got = sorted((f.check_id, f.subject) for f in run_checks(sc.dataset))
    assert got == sorted(sc.expected_findings)


def test_every_check_has_a_positive_and_a_clean_subject(sc) -> None:  # type: ignore[no-untyped-def]
    fired = {c for c, _ in sc.expected_findings}
    assert fired == {cid for cid, _, _ in CHECKS}
    flagged = {s for _, s in sc.expected_findings}
    clean = {a.sam for a in sc.dataset.accounts.values()} - flagged
    # clean negatives the checks must leave alone
    assert {"a.garcia", "adm.dpatel", "svc-sql", "bg-admin"} <= clean
    # h.sato never logged on but is inside the 30-day grace: no IAM-004
    assert ("IAM-004", "h.sato") not in sc.expected_findings


def test_future_termination_is_not_a_leaver(sc) -> None:  # type: ignore[no-untyped-def]
    assert not sc.dataset.is_terminated("E1009")
    ds = replace(sc.dataset, as_of=sc.dataset.as_of + timedelta(days=30))
    assert ("IAM-001", "i.novak") in {(f.check_id, f.subject) for f in run_checks(ds)}


def test_termination_date_itself_counts(sc) -> None:  # type: ignore[no-untyped-def]
    from datetime import date

    ds = replace(sc.dataset, as_of=date(2026, 2, 15))
    assert ("IAM-001", "b.okafor") in {(f.check_id, f.subject) for f in run_checks(ds)}


def test_stale_window_edge(sc) -> None:  # type: ignore[no-untyped-def]
    # e.moreau last logon 2025-10-01 09:00Z; stale_days strictly greater
    ds = replace(sc.dataset, stale_days=151)
    assert ("IAM-004", "e.moreau") not in {(f.check_id, f.subject) for f in run_checks(ds)}
    ds = replace(sc.dataset, stale_days=150)
    assert ("IAM-004", "e.moreau") in {(f.check_id, f.subject) for f in run_checks(ds)}


def test_revocation_verdicts(sc) -> None:  # type: ignore[no-untyped-def]
    got = {r.revocation_id: verify(r, sc.snapshots).verdict.value for r, _ in sc.revocations}
    want = {r.revocation_id: v for r, v in sc.revocations}
    assert got == want
    assert set(want.values()) == {v.value for v in Verdict}  # every verdict exercised


def test_revocation_fails_closed_without_snapshots() -> None:
    rev = Revocation("r", f"{DOM}-1", f"{DOM}-512", NOW)
    assert verify(rev, []).verdict is Verdict.PENDING


def test_revocation_min_snapshots_parameter(sc) -> None:  # type: ignore[no-untyped-def]
    rev = next(r for r, _ in sc.revocations if r.revocation_id == "RV-6")
    assert verify(rev, sc.snapshots, min_snapshots=1).verdict is Verdict.APPLIED_AND_HELD


def test_snapshot_before_grace_is_ignored() -> None:
    rev = Revocation("r", f"{DOM}-1", f"{DOM}-512", NOW)
    early = Snapshot(
        NOW + timedelta(minutes=14),
        frozenset(),
        frozenset(),
        frozenset({f"{DOM}-512"}),
        frozenset({f"{DOM}-1"}),
    )
    assert verify(rev, [early]).verdict is Verdict.PENDING


def _clean_review_dataset(sc):  # type: ignore[no-untyped-def]
    # drop members that cannot get a reviewer so a fully valid campaign exists
    drop = {f"{DOM}-1603", f"{DOM}-1999", f"{DOM}-1300"}
    return replace(
        sc.dataset, memberships=[m for m in sc.dataset.memberships if m.member_sid not in drop]
    )


def _decide(rows: list[dict[str, str]], decision: str = "KEEP") -> list[dict[str, str]]:
    return [r | {"Decision": decision, "Reason": "role requires it"} for r in rows]


def test_review_generate_scope(sc) -> None:  # type: ignore[no-untyped-def]
    rows = generate(sc.dataset)
    groups = {r["GroupName"] for r in rows}
    assert groups == {"Domain Admins", "payment-approvers"}  # lab-printers is out of scope
    reviewers = {r["SamAccountName"]: r["ReviewerEmpNo"] for r in rows}
    assert reviewers["d.patel"] == "E1006" and reviewers["adm.dpatel"] == "E1006"
    assert reviewers["svc-web"] == "UNASSIGNED"


def test_review_valid_campaign_yields_revocations(sc) -> None:  # type: ignore[no-untyped-def]
    ds = _clean_review_dataset(sc)
    rows = _decide(generate(ds))
    rows[0]["Decision"] = "REVOKE"
    res = validate(ds, parse_completed(to_csv(rows)), NOW)
    assert res.ok, res.errors
    assert len(res.revocations) == 1 and res.revocations[0].revocation_id == rows[0]["ReviewID"]


@pytest.mark.parametrize(
    ("mutate", "error"),
    [
        (lambda rows: rows[:-1], "no decision recorded"),
        (lambda rows: [*rows, rows[0]], "duplicate row"),
        (lambda rows: [rows[0] | {"Decision": "MAYBE"}, *rows[1:]], "KEEP or REVOKE"),
        (lambda rows: [rows[0] | {"GroupSID": f"{DOM}-1105"}, *rows[1:]], "GroupSID changed"),
        (lambda rows: [rows[0] | {"ReviewID": "R-forged"}, *rows[1:]], "not part of this campaign"),
    ],
)
def test_review_rejects_tampering(sc, mutate, error: str) -> None:  # type: ignore[no-untyped-def]
    ds = _clean_review_dataset(sc)
    res = validate(ds, mutate(_decide(generate(ds))), NOW)
    assert not res.ok and any(error in e for e in res.errors)
    assert res.revocations == ()


def test_review_privileged_keep_needs_reason(sc) -> None:  # type: ignore[no-untyped-def]
    ds = _clean_review_dataset(sc)
    rows = _decide(generate(ds))
    target = next(r for r in rows if r["Privileged"] == "True")
    target["Reason"] = ""
    res = validate(ds, rows, NOW)
    assert any("needs a reason" in e for e in res.errors)


def test_review_self_review_and_inactive_reviewer(sc) -> None:  # type: ignore[no-untyped-def]
    ds = _clean_review_dataset(sc)
    reg = dict(ds.registry)
    reg["bg-admin"] = replace(reg["bg-admin"], owner="E1007")  # terminated owner
    # a service-type registration owned by the person who uses it: owner reviews own access
    reg["d.patel"] = replace(reg["svc-sql"], sam="d.patel", owner="E1004")
    ds2 = replace(ds, registry=reg)
    res = validate(ds2, _decide(generate(ds2)), NOW)
    assert any("self-review" in e for e in res.errors)
    assert any("not an active employee" in e for e in res.errors)


def test_review_unassigned_rows_block_the_campaign(sc) -> None:  # type: ignore[no-untyped-def]
    res = validate(sc.dataset, _decide(generate(sc.dataset)), NOW)
    assert any("no reviewer could be assigned" in e for e in res.errors)


def test_loader_rejects_bad_columns(tmp_path: Path) -> None:
    shutil.copytree(FIX, tmp_path / "id")
    p = tmp_path / "id" / "employees.csv"
    rows = list(csv.reader(p.open(encoding="utf-8")))
    rows[0][0] = "employeeNumber"
    with p.open("w", newline="", encoding="utf-8") as fh:
        csv.writer(fh).writerows(rows)
    with pytest.raises(FixtureError, match="columns must be exactly"):
        load(tmp_path / "id")


def test_loader_rejects_termination_without_status(tmp_path: Path) -> None:
    shutil.copytree(FIX, tmp_path / "id")
    p = tmp_path / "id" / "employees.csv"
    text = p.read_text(encoding="utf-8").replace(
        "Active,2019-02-01,", "Active,2019-02-01,2026-01-01", 1
    )
    p.write_text(text, encoding="utf-8")
    with pytest.raises(FixtureError, match="only when Terminated"):
        load(tmp_path / "id")


def test_cli_paths(capsys) -> None:  # type: ignore[no-untyped-def]
    assert main(["check", str(FIX)]) == 0
    assert "MATCHES" in capsys.readouterr().out
    assert main(["revocations", str(FIX)]) == 0
    capsys.readouterr()
    assert main(["review-template", str(FIX)]) == 0
    assert capsys.readouterr().out.startswith("ReviewID,ReviewerEmpNo")
    assert main(["check", str(FIX / "nope")]) == 2


def _snap(at: datetime, rows: list[tuple[str, str]], groups: set[str]) -> Snapshot:
    from hl_identity.model import Membership

    ms = [Membership(g, g, m) for g, m in rows]
    return Snapshot.build(at, ms, frozenset(groups), frozenset({f"{DOM}-1", f"{DOM}-2"}))


def test_removing_last_member_is_applied_not_unknown() -> None:
    da = f"{DOM}-512"
    rev = Revocation("r", f"{DOM}-1", da, NOW)
    snaps = [
        _snap(NOW - timedelta(hours=1), [(da, f"{DOM}-1")], {da}),
        _snap(NOW + timedelta(hours=1), [], {da}),
        _snap(NOW + timedelta(hours=2), [], {da}),
    ]
    assert verify(rev, snaps).verdict is Verdict.APPLIED_AND_HELD


def test_exports_seconds_apart_are_one_cycle() -> None:
    da = f"{DOM}-512"
    rev = Revocation("r", f"{DOM}-1", da, NOW)
    t1 = NOW + timedelta(hours=1)
    snaps = [
        _snap(NOW - timedelta(hours=1), [(da, f"{DOM}-1")], {da}),
        _snap(t1, [], {da}),
        _snap(t1 + timedelta(seconds=1), [], {da}),
    ]
    assert verify(rev, snaps).verdict is Verdict.PENDING


def test_never_present_membership_has_no_baseline() -> None:
    da = f"{DOM}-512"
    rev = Revocation("r", f"{DOM}-2", da, NOW)
    snaps = [
        _snap(NOW - timedelta(hours=1), [(da, f"{DOM}-1")], {da}),
        _snap(NOW + timedelta(hours=1), [(da, f"{DOM}-1")], {da}),
        _snap(NOW + timedelta(hours=2), [(da, f"{DOM}-1")], {da}),
    ]
    assert verify(rev, snaps).verdict is Verdict.NO_BASELINE


def test_nested_privileged_access_is_reported(sc) -> None:  # type: ignore[no-untyped-def]
    found = {(f.check_id, f.subject): f.detail for f in run_checks(sc.dataset)}
    assert "via it-tier0" in found[("IAM-007", "i.novak")]
    assert not any(s == f"{DOM}-1300" for _, s in found)  # the nested group is not dangling


def test_expired_or_orphaned_approval_is_not_approval(sc) -> None:  # type: ignore[no-untyped-def]
    from datetime import date

    reg = dict(sc.dataset.registry)
    reg["adm.dpatel"] = replace(reg["adm.dpatel"], expires_on=date(2025, 1, 1))
    found = {(f.check_id, f.subject) for f in run_checks(replace(sc.dataset, registry=reg))}
    assert ("IAM-007", "adm.dpatel") in found
    reg["adm.dpatel"] = replace(reg["adm.dpatel"], expires_on=None, owner="E1007")
    found = {(f.check_id, f.subject) for f in run_checks(replace(sc.dataset, registry=reg))}
    assert ("IAM-007", "adm.dpatel") in found


def test_shared_employee_id_and_expired_account(sc) -> None:  # type: ignore[no-untyped-def]
    accts = dict(sc.dataset.accounts)
    clone = replace(accts[f"{DOM}-1501"], sam="a.garcia2", sid=f"{DOM}-1599")
    accts[clone.sid] = clone
    found = {(f.check_id, f.subject) for f in run_checks(replace(sc.dataset, accounts=accts))}
    assert {("IAM-010", "a.garcia"), ("IAM-010", "a.garcia2")} <= found
    accts = dict(sc.dataset.accounts)
    b = accts[f"{DOM}-1502"]
    accts[b.sid] = replace(b, expires=datetime(2026, 2, 15, tzinfo=UTC))
    found = {(f.check_id, f.subject) for f in run_checks(replace(sc.dataset, accounts=accts))}
    assert ("IAM-001", "b.okafor") not in found  # cannot log on any more
    assert ("IAM-002", "b.okafor") in found  # but the group membership is still there


def test_review_csv_escapes_formulas(sc) -> None:  # type: ignore[no-untyped-def]
    from hl_identity.model import Membership

    ms = [
        *sc.dataset.memberships,
        Membership(f"{DOM}-512", '=HYPERLINK("http://x","y")', f"{DOM}-1501"),
    ]
    text = to_csv(generate(replace(sc.dataset, memberships=ms)))
    assert "'=HYPERLINK" in text and ',"=HYPERLINK' not in text


def test_review_replay_from_other_campaign_rejected(sc) -> None:  # type: ignore[no-untyped-def]
    ds = _clean_review_dataset(sc)
    old = _decide(generate(replace(ds, as_of=ds.as_of - timedelta(days=90))))
    res = validate(ds, old, NOW)
    assert any("not part of this campaign" in e for e in res.errors)


def test_review_parse_tolerates_bom_and_short_rows(sc) -> None:  # type: ignore[no-untyped-def]
    ds = _clean_review_dataset(sc)
    lines = to_csv(generate(ds)).splitlines()
    short = lines[1].rsplit(",", 2)[0]  # drop Decision and Reason
    rows = parse_completed("\ufeff" + "\n".join([lines[0], short, *lines[2:]]))
    res = validate(ds, rows, NOW)
    assert any("KEEP or REVOKE" in e for e in res.errors)


@pytest.mark.parametrize(
    ("old", "new", "error"),
    [
        ("Ava,Garcia", ",Garcia", "required"),
        ("ben.okafor@example.com", "ava.garcia@example.com", "email"),
        (",Active,2019-02-01,", ",Active,not-a-date,", "bad date"),
        ("E1003,Active", "E1099,Active", "unknown"),
        ("2020-05-11,2026-02-15", "2026-05-11,2026-02-15", "before hireDate"),
        ("Controller,,Active", "Controller,E1001,Active", "cycle"),
        ("Accounts Payable Clerk,E1003", "Accounts Payable Clerk,E1002", "inactive"),
    ],
)
def test_hr_feed_rules(tmp_path: Path, old: str, new: str, error: str) -> None:
    shutil.copytree(FIX, tmp_path / "id")
    p = tmp_path / "id" / "employees.csv"
    text = p.read_text(encoding="utf-8")
    assert old in text
    p.write_text(text.replace(old, new, 1), encoding="utf-8")
    with pytest.raises(FixtureError, match=error):
        load(tmp_path / "id")


def test_spn_type_name_rejected_and_bom_accepted(tmp_path: Path) -> None:
    shutil.copytree(FIX, tmp_path / "id")
    p = tmp_path / "id" / "directory_users.csv"
    p.write_text("\ufeff" + p.read_text(encoding="utf-8"), encoding="utf-8")
    load(tmp_path / "id")  # BOM from Excel or Export-Csv is fine
    p.write_text(
        p.read_text(encoding="utf-8").replace(
            "HTTP/web01.lab.example",
            "Microsoft.ActiveDirectory.Management.ADPropertyValueCollection",
        ),
        encoding="utf-8",
    )
    with pytest.raises(FixtureError, match="type name"):
        load(tmp_path / "id")
