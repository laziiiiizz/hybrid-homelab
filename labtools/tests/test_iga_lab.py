"""Identity lab: reference sync model (convergence, idempotency, crash recovery), synthetic
datasets, certification campaigns. Cross-checks the model against the independent checks."""

from __future__ import annotations

import random
from pathlib import Path

import pytest

from hl_iga import campaign, checks, data, dataset, proof, reconcile

FX = Path(__file__).resolve().parent.parent / "fixtures" / "iga"
CFG = data.Config(admin_allowlist=("svc-backup",))


def world(d: Path) -> checks.World:
    cols = data.load_columns(None)
    return checks.World(
        data.load_hr(d / "hr.csv", cols),
        data.load_ad(d / "ad.csv", cols),
        data.load_config(d / "config.json"),
    )


@pytest.mark.parametrize("seed", range(60))
def test_sync_converges_in_one_round_and_satisfies_every_check(seed: int) -> None:
    hr = dataset.hr_feed(40, seed)
    ad = dataset.messy_directory(hr, seed)
    final, rounds = reconcile.converge(hr, ad, CFG)
    assert rounds == 1
    assert reconcile.plan(hr, final, CFG) == []
    assert checks.run_all(checks.World(hr, final, CFG)) == []


@pytest.mark.parametrize("seed", range(15))
def test_crash_after_any_step_recovers_to_the_same_state(seed: int) -> None:
    hr = dataset.hr_feed(25, seed)
    ad = dataset.messy_directory(hr, seed)
    steps = reconcile.plan(hr, ad, CFG)
    full = reconcile.apply(hr, ad, steps)
    for k in range(len(steps) + 1):
        partial = reconcile.apply(hr, ad, steps[:k])
        resumed, _ = reconcile.converge(hr, partial, CFG)
        assert resumed == full, f"seed {seed}: stopping after step {k} ends elsewhere"


def test_applying_twice_is_applying_once() -> None:
    hr = dataset.hr_feed(30, 7)
    ad = dataset.messy_directory(hr, 7)
    steps = reconcile.plan(hr, ad, CFG)
    once = reconcile.apply(hr, ad, steps)
    assert reconcile.apply(hr, once, steps) == once


def test_unmanaged_groups_and_service_accounts_survive() -> None:
    hr = dataset.hr_feed(40, 3)
    ad = dataset.messy_directory(hr, 3)
    final, _ = reconcile.converge(hr, ad, CFG)
    before_vpn = {a.sam for a in ad if "VPN-Users" in a.groups}
    after_vpn = {a.sam for a in final if "VPN-Users" in a.groups}
    assert before_vpn and before_vpn == after_vpn
    svc = next(a for a in final if a.sam == "svc-backup")
    assert svc.enabled and "Backup Operators" in svc.groups


def test_order_creates_first_managers_last() -> None:
    w = world(FX / "defects")
    steps = reconcile.plan(w.people, w.accounts, w.cfg)
    actions = [s.action for s in steps]
    assert actions[0] == "create" and actions[-1] == "set_manager"
    assert [s.rank for s in steps] == sorted(s.rank for s in steps)


def test_defects_fixture_steps() -> None:
    w = world(FX / "defects")
    got = {str(s) for s in reconcile.plan(w.people, w.accounts, w.cfg)}
    for want in (
        "create E1021 Corp/Users/HR",
        "enable E1031",
        "move E1003 Corp/Users/Finance",
        "add_group E1003 GG-Finance",
        "remove_group E1003 GG-IT",
        "disable E1040",
        "move E1040 Corp/Disabled",
        "remove_group E1040 Payments-Initiate",
        "disable E1099",
        "disable tmp.contractor",
        "set_manager E1012 E1010",
        "remove_group E1012 Linux-Admins",
        "add_group E1011 Linux-Admins",
        "remove_group E1041 Linux-Admins",
        "remove_group E1020 GG-Finance",
    ):
        assert want in got, want
    # the sync never touches built-in admin groups or unmanaged groups
    assert not any(
        "Domain Admins" in s or "Account Operators" in s or "VPN-Users" in s for s in got
    )
    final, _ = reconcile.converge(w.people, w.accounts, w.cfg)
    left = {(f.check, f.subject) for f in checks.run_all(checks.World(w.people, final, w.cfg))}
    # left for a human: a second account, a person's admin rights, an unlisted service account
    assert left == {("LC-01", "E1030"), ("PA-04", "E1010"), ("PA-04", "svc-legacy")}


def test_midpoint_mode_leaves_payment_groups_to_midpoint() -> None:
    cfg = data.Config(payment_group_owner="MidPoint", admin_allowlist=("svc-backup",))
    hr = dataset.hr_feed(40, 11)
    ad = dataset.messy_directory(hr, 11)
    steps = reconcile.plan(hr, ad, cfg)
    assert not any(s.value in cfg.payment_groups for s in steps)
    final, _ = reconcile.converge(hr, ad, cfg)
    left = checks.run_all(checks.World(hr, final, cfg))
    # only holders of midPoint-owned payment groups remain (README: verify in midPoint)
    assert left and {f.check for f in left} <= {"PA-02", "PA-05"}


def test_create_on_an_existing_account_changes_nothing() -> None:
    a = data.Account(
        "E1", "E1", False, "CN=E1,OU=Disabled,OU=Corp,DC=corp,DC=lab", "", frozenset({"X"})
    )
    out = reconcile.apply([], [a], [reconcile.Step(0, "E1", "create", "Corp/Users/IT")])
    assert out == [a]


def test_apply_refuses_unknown_account() -> None:
    with pytest.raises(KeyError):
        reconcile.apply([], [], [reconcile.Step(1, "ghost", "enable")])


def test_dataset_is_seeded_and_synthetic() -> None:
    assert dataset.hr_feed(30, 5) == dataset.hr_feed(30, 5)
    assert dataset.hr_feed(30, 5) != dataset.hr_feed(30, 6)
    hr = dataset.hr_feed(30, 5)
    assert len(hr) == 30 and len({p.employee_id for p in hr}) == 30
    assert all(p.name.startswith(("Person ", "Manager ")) for p in hr)


# --- certification --------------------------------------------------------------------


def _items() -> list[campaign.Item]:
    return campaign.generate(world(FX / "defects"), "CR-T", "sec.officer")


def _decide_all(items: list[campaign.Item]) -> list[campaign.Decision]:
    return [campaign.Decision(i.item_id, i.reviewer, "KEEP", "approved by test") for i in items]


def test_campaign_routes_reviewers() -> None:
    items = {(i.member_sam, i.group): i for i in _items()}
    assert items[("E1001", "Payments-Initiate")].reviewer == "E1000"
    assert items[("E1010", "Domain Admins")].reviewer == "sec.officer"
    assert items[("E1002", "Payments-Approve")].sod_conflict
    assert not any(i.reviewer.lower() == i.member_sam.lower() for i in items.values())
    assert len({i.item_id for i in items.values()}) == len(items)
    assert _items() == _items()  # stable IDs across runs


def test_self_review_escalates() -> None:
    w = world(FX / "clean")
    # make the Finance manager hold Payments-Approve: their manager is nobody, so it escalates
    accts = [
        a
        if a.sam != "E1000"
        else data.Account(
            a.sam, a.employee_id, a.enabled, a.dn, a.manager_sam, a.groups | {"Payments-Approve"}
        )
        for a in w.accounts
    ]
    items = campaign.generate(checks.World(w.people, accts, w.cfg), "CR-T", "sec.officer")
    it = next(i for i in items if i.member_sam == "E1000")
    assert it.reviewer == "sec.officer"


def test_own_manager_never_reviews_themselves() -> None:
    w = world(FX / "clean")
    people = [
        p
        if p.employee_id != "E1001"
        else data.Person(p.employee_id, p.name, p.department, p.title, p.active, "E1001")
        for p in w.people
    ]
    items = campaign.generate(checks.World(people, w.accounts, w.cfg), "CR-T", "sec.officer")
    it = next(i for i in items if i.member_sam == "E1001")
    assert it.reviewer == "sec.officer"
    owner_self = campaign.generate(
        checks.World(
            w.people,
            [
                *w.accounts,
                data.Account(
                    "svc-x",
                    "",
                    True,
                    "CN=svc-x,OU=Servers,OU=Corp,DC=corp,DC=lab",
                    "",
                    frozenset({"Linux-Admins"}),
                ),
            ],
            w.cfg,
        ),
        "CR-T",
        "sec.officer",
        {"Linux-Admins": "svc-x"},
    )
    assert next(i for i in owner_self if i.member_sam == "svc-x").reviewer == "sec.officer"


def test_orphan_without_owner_blocks_completion() -> None:
    w = world(FX / "defects")
    accts = [
        *w.accounts,
        data.Account(
            "ghost",
            "",
            True,
            "CN=ghost,OU=Servers,OU=Corp,DC=corp,DC=lab",
            "",
            frozenset({"Linux-Admins"}),
        ),
    ]
    items = campaign.generate(checks.World(w.people, accts, w.cfg), "CR-T", "sec.officer")
    probs = campaign.validate(items, _decide_all(items))
    assert any("no reviewer for ghost" in p for p in probs)
    owned = campaign.generate(
        checks.World(w.people, accts, w.cfg), "CR-T", "sec.officer", {"Linux-Admins": "E1010"}
    )
    assert campaign.validate(owned, _decide_all(owned)) == []


def test_validate_catches_bad_decisions() -> None:
    items = _items()
    good = _decide_all(items)
    assert campaign.validate(items, good) == []
    sod = next(i for i in items if i.sod_conflict)
    priv = next(i for i in items if i.privileged and i is not items[0])
    bad = [d for d in good if d.item_id not in (sod.item_id, priv.item_id, items[0].item_id)]
    bad += [
        campaign.Decision(sod.item_id, sod.reviewer, "KEEP"),
        campaign.Decision(priv.item_id, "someone.else", "REVOKE"),
        campaign.Decision("CR-T-nope", "x", "KEEP"),
        good[-1],
        campaign.Decision(items[0].item_id, items[0].reviewer, "MAYBE"),
    ]
    probs = " | ".join(campaign.validate(items, bad))
    for msg in (
        "needs a justification",
        "assigned to",
        "not in the campaign",
        "more than once",
        "KEEP or REVOKE",
    ):
        assert msg in probs, msg
    missing = campaign.validate(items, good[1:])
    assert any("not decided" in p for p in missing)


def test_revocations_flow_into_proof(tmp_path: Path) -> None:
    w = world(FX / "defects")
    items = campaign.generate(w, "CR-T", "sec.officer")
    rng = random.Random(1)  # noqa: S311
    decs = [
        campaign.Decision(i.item_id, i.reviewer, rng.choice(["KEEP", "REVOKE"]), "ok")
        for i in items
    ]
    text = campaign.decisions_csv(items, decs)
    path = tmp_path / "decisions.csv"
    path.write_text(text, encoding="utf-8")
    parsed = data.load_decisions(path, data.DEFAULT_COLUMNS)
    after = [
        a
        if not any(d.member_sam == a.sam and d.decision == "REVOKE" for d in parsed)
        else data.Account(
            a.sam,
            a.employee_id,
            a.enabled,
            a.dn,
            a.manager_sam,
            a.groups
            - {d.group for d in parsed if d.member_sam == a.sam and d.decision == "REVOKE"},
        )
        for a in w.accounts
    ]
    assert proof.rv01_revocations(parsed, w.accounts, after) == []
    assert proof.rv01_revocations(parsed, w.accounts, w.accounts) or not any(
        d.decision == "REVOKE" for d in parsed
    )


def test_items_csv_neutralizes_formulas() -> None:
    item = campaign.Item("CR-1", "=cmd|' /C calc'!A0", "Linux-Admins", "@x", False, False)
    text = campaign.items_csv([item])
    assert "'=cmd" in text and "'@x" in text
