"""Independent reference model of the HR-driven directory sync, for testing plans.

Given the HR feed and a directory snapshot it computes the desired state, a step plan, and the
result of applying any prefix of that plan. Properties the tests prove: the plan converges
(re-planning after apply gives nothing), re-running is a no-op (idempotent), and a sync that
stops after any step and runs again ends in the same state (crash recovery).

It is a model, not the sync: ad/LabDirectory.psm1 stays the implementation. Use it as an
oracle: feed the same inputs to Get-LabDirectoryPlan and compare the step lists.
"""

from __future__ import annotations

from dataclasses import dataclass, replace

from .checks import World
from .data import Account, Config, Person

ORDER = {
    "create": 0,
    "enable": 1,
    "move": 2,
    "add_group": 3,
    "remove_group": 4,
    "disable": 5,
    "set_manager": 6,
}


@dataclass(frozen=True, order=True)
class Step:
    rank: int
    sam: str
    action: str
    value: str = ""

    def __str__(self) -> str:
        return f"{self.action} {self.sam} {self.value}".rstrip()


def _dn(sam: str, ou: str) -> str:
    return f"CN={sam}," + ",".join(f"OU={x}" for x in reversed(ou.split("/"))) + ",DC=corp,DC=lab"


def _role_groups(cfg: Config, p: Person) -> set[str]:
    groups = {cfg.department_group_prefix + p.department}
    g = cfg.role_titles.get(p.title)
    if g and not (g in cfg.payment_groups and cfg.payment_group_owner == "MidPoint"):
        groups.add(g)
    return groups


def plan(people: list[Person], accounts: list[Account], cfg: Config) -> list[Step]:
    w = World(people, accounts, cfg)
    steps: list[Step] = []

    def add(sam: str, action: str, value: str = "") -> None:
        steps.append(Step(ORDER[action], sam, action, value))

    for p in people:
        accts = w.acct_by_emp.get(p.employee_id, [])
        if not accts:
            if p.active:
                add(p.employee_id, "create", f"{cfg.users_ou}/{p.department}")
                for g in sorted(_role_groups(cfg, p)):
                    add(p.employee_id, "add_group", g)
            continue
        for a in accts:
            if p.active:
                want_ou = f"{cfg.users_ou}/{p.department}"
                if not a.enabled:
                    add(a.sam, "enable")
                if a.ou_path != want_ou:
                    add(a.sam, "move", want_ou)
                want = _role_groups(cfg, p)
                for g in sorted(want - a.groups):
                    add(a.sam, "add_group", g)
                for g in sorted(a.groups - want):
                    if cfg.is_managed(g):
                        add(a.sam, "remove_group", g)
            else:
                if a.ou_path != cfg.disabled_ou:
                    add(a.sam, "move", cfg.disabled_ou)
                for g in sorted(a.groups):
                    if cfg.is_managed(g):
                        add(a.sam, "remove_group", g)
                if a.enabled:
                    add(a.sam, "disable")
    for a in accounts:
        if w.in_users(a) and w.person_of(a) is None and a.enabled:
            add(a.sam, "disable")
    # managers last, once every account exists
    sam_of = {eid: sorted(x.sam for x in xs)[0] for eid, xs in w.acct_by_emp.items()}
    for p in people:
        if p.active and p.manager_id and p.employee_id not in sam_of:
            sam_of[p.employee_id] = p.employee_id  # created above
    for p in people:
        if not p.active or not p.manager_id:
            continue
        mgr = sam_of.get(p.manager_id)
        if mgr is None:
            mgr_person = w.by_emp.get(p.manager_id)
            if mgr_person is None or not mgr_person.active:
                continue
            mgr = p.manager_id
        for a in w.acct_by_emp.get(p.employee_id, []) or [
            Account(p.employee_id, "", True, "", "", frozenset())
        ]:
            if a.manager_sam.lower() != mgr.lower():
                add(a.sam, "set_manager", mgr)
    return sorted(steps)


def apply(people: list[Person], accounts: list[Account], steps: list[Step]) -> list[Account]:
    """Return the directory after the steps, in order. Unknown accounts in a step are an error."""
    emp_of = {p.employee_id: p for p in people}
    by = {a.sam.lower(): a for a in accounts}
    for s in steps:
        key = s.sam.lower()
        if s.action == "create":
            if key in by:
                continue  # idempotent: already created
            by[key] = Account(
                s.sam, s.sam if s.sam in emp_of else "", True, _dn(s.sam, s.value), "", frozenset()
            )
            continue
        if key not in by:
            raise KeyError(f"step {s} names an account that does not exist")
        a = by[key]
        if s.action == "enable":
            a = replace(a, enabled=True)
        elif s.action == "disable":
            a = replace(a, enabled=False)
        elif s.action == "move":
            a = replace(a, dn=_dn(a.sam, s.value))
        elif s.action == "add_group":
            a = replace(a, groups=a.groups | {s.value})
        elif s.action == "remove_group":
            a = replace(a, groups=a.groups - {s.value})
        elif s.action == "set_manager":
            a = replace(a, manager_sam=s.value)
        else:
            raise ValueError(f"unknown action {s.action}")
        by[key] = a
    return sorted(by.values(), key=lambda x: x.sam.lower())


def converge(
    people: list[Person], accounts: list[Account], cfg: Config, max_rounds: int = 5
) -> tuple[list[Account], int]:
    """Plan and apply until nothing is left; returns the final directory and rounds used."""
    cur = accounts
    for n in range(1, max_rounds + 1):
        steps = plan(people, cur, cfg)
        if not steps:
            return cur, n - 1
        cur = apply(people, cur, steps)
    raise RuntimeError(f"no convergence after {max_rounds} rounds")
