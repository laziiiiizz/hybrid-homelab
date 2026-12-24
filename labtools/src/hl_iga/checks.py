"""Lifecycle (LC) and privileged-access (PA) checks against the identity design.

Each check returns findings; an empty list means the directory matches the HR feed for that
rule. Matching is on employee ID, never on display names.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from .data import Account, Config, Person

CRITICAL, HIGH, MEDIUM = "critical", "high", "medium"


@dataclass(frozen=True, order=True)
class Finding:
    check: str
    subject: str
    severity: str
    detail: str


@dataclass
class World:
    people: list[Person]
    accounts: list[Account]
    cfg: Config

    def __post_init__(self) -> None:
        self.by_emp = {p.employee_id: p for p in self.people}
        self.acct_by_emp: dict[str, list[Account]] = {}
        for a in self.accounts:
            if a.employee_id:
                self.acct_by_emp.setdefault(a.employee_id, []).append(a)
        self.by_sam = {a.sam.lower(): a for a in self.accounts}

    def person_of(self, a: Account) -> Person | None:
        return self.by_emp.get(a.employee_id) if a.employee_id else None

    def in_users(self, a: Account) -> bool:
        return a.ou_path == self.cfg.users_ou or a.ou_path.startswith(self.cfg.users_ou + "/")

    def members(self, group: str) -> list[Account]:
        return [a for a in self.accounts if group in a.groups]


def lc01_joiners(w: World) -> list[Finding]:
    """Every active person has exactly one enabled account in Corp/Users/<Department>."""
    out = []
    for p in w.people:
        if not p.active:
            continue
        accts = w.acct_by_emp.get(p.employee_id, [])
        if not accts:
            out.append(Finding("LC-01", p.employee_id, HIGH, "active employee has no account"))
            continue
        if len(accts) > 1:
            sams = ",".join(sorted(a.sam for a in accts))
            out.append(Finding("LC-01", p.employee_id, HIGH, f"more than one account: {sams}"))
        for a in accts:
            if not a.enabled:
                out.append(Finding("LC-01", a.sam, HIGH, "active employee's account is disabled"))
    return out


def lc02_movers(w: World) -> list[Finding]:
    """Active accounts sit in their HR department's OU and hold exactly that GG-<Department>."""
    out = []
    pre = w.cfg.department_group_prefix
    for a in w.accounts:
        p = w.person_of(a)
        if p is None or not p.active:
            continue
        want_ou = f"{w.cfg.users_ou}/{p.department}"
        if a.ou_path != want_ou:
            out.append(
                Finding("LC-02", a.sam, MEDIUM, f"in {a.ou_path or '(no OU)'}, HR says {want_ou}")
            )
        dept_groups = sorted(g for g in a.groups if g.startswith(pre))
        if dept_groups != [pre + p.department]:
            out.append(
                Finding(
                    "LC-02",
                    a.sam,
                    MEDIUM,
                    f"department groups {dept_groups}, HR says {pre}{p.department}",
                )
            )
    return out


def lc03_leavers(w: World) -> list[Finding]:
    """Terminated people: disabled, in Corp/Disabled, no managed groups (others may stay)."""
    out = []
    for p in w.people:
        if p.active:
            continue
        for a in w.acct_by_emp.get(p.employee_id, []):
            if a.enabled:
                out.append(Finding("LC-03", a.sam, CRITICAL, "leaver's account is enabled"))
            if a.ou_path != w.cfg.disabled_ou:
                out.append(
                    Finding(
                        "LC-03", a.sam, MEDIUM, f"leaver is in {a.ou_path}, not {w.cfg.disabled_ou}"
                    )
                )
            kept = sorted(g for g in a.groups if w.cfg.is_managed(g))
            if kept:
                out.append(
                    Finding("LC-03", a.sam, HIGH, f"leaver still holds managed groups {kept}")
                )
    return out


def lc04_orphans(w: World) -> list[Finding]:
    """An account under Corp/Users with no HR record must be disabled. Others are left alone."""
    out = []
    for a in w.accounts:
        if not w.in_users(a) or w.person_of(a) is not None:
            continue
        if a.enabled:
            why = (
                "no employee ID" if not a.employee_id else f"employee ID {a.employee_id} not in HR"
            )
            out.append(
                Finding("LC-04", a.sam, HIGH, f"enabled account in {w.cfg.users_ou} with {why}")
            )
    return out


def lc05_managers(w: World) -> list[Finding]:
    """An active account's manager is the HR manager's account."""
    out = []
    for a in w.accounts:
        p = w.person_of(a)
        if p is None or not p.active or not p.manager_id:
            continue
        mgr_accts = w.acct_by_emp.get(p.manager_id, [])
        want = {m.sam.lower() for m in mgr_accts}
        if not want:
            continue  # LC-01 reports a manager without an account
        if a.manager_sam.lower() not in want:
            out.append(
                Finding(
                    "LC-05",
                    a.sam,
                    MEDIUM,
                    f"manager is {a.manager_sam or '(none)'}, HR says employee {p.manager_id}",
                )
            )
    return out


def _expected_holders(w: World, group: str) -> set[str]:
    titles = {t for t, g in w.cfg.role_titles.items() if g == group}
    sams = set()
    for p in w.people:
        if p.active and p.title in titles:
            sams |= {a.sam.lower() for a in w.acct_by_emp.get(p.employee_id, []) if a.enabled}
    return sams


def _role_group(w: World, check: str, group: str) -> list[Finding]:
    out = []
    want = _expected_holders(w, group)
    have = {a.sam.lower() for a in w.members(group)}
    for sam in sorted(have - want):
        out.append(
            Finding(check, w.by_sam[sam].sam, CRITICAL, f"in {group} without the HR title for it")
        )
    for sam in sorted(want - have):
        out.append(
            Finding(check, w.by_sam[sam].sam, MEDIUM, f"HR title expects {group}, not a member")
        )
    return out


def pa01_linux_admins(w: World) -> list[Finding]:
    """Linux-Admins (login + sudo on Linux) holds exactly the active Systems Administrators."""
    return _role_group(w, "PA-01", "Linux-Admins")


def pa02_payment_roles(w: World) -> list[Finding]:
    """HR mode: payment groups follow titles. MidPoint mode: midPoint owns them; only
    disabled or unknown holders are reported here (decisions are checked by RV-01)."""
    out = []
    for g in w.cfg.payment_groups:
        if w.cfg.payment_group_owner == "HR":
            out += _role_group(w, "PA-02", g)
        else:
            for a in w.members(g):
                p = w.person_of(a)
                if p is None or not p.active or not a.enabled:
                    out.append(
                        Finding(
                            "PA-02", a.sam, CRITICAL, f"{g} held by an inactive or unknown account"
                        )
                    )
    return out


def pa03_sod(w: World) -> list[Finding]:
    """No one may both initiate and approve payments."""
    a_grp, b_grp = w.cfg.payment_groups
    both = {a.sam for a in w.members(a_grp)} & {a.sam for a in w.members(b_grp)}
    return [Finding("PA-03", s, CRITICAL, f"in both {a_grp} and {b_grp}") for s in sorted(both)]


def pa04_builtin_admins(w: World) -> list[Finding]:
    """Built-in privileged groups hold only allow-listed admins, never a person's daily account."""
    out = []
    allow = {s.lower() for s in w.cfg.admin_allowlist}
    for g in w.cfg.privileged_builtin:
        for a in w.members(g):
            if a.sam.lower() in allow:
                continue
            kind = (
                "a person's standard account"
                if w.person_of(a)
                else "an account not on the admin allow list"
            )
            out.append(Finding("PA-04", a.sam, CRITICAL, f"{g} contains {kind}"))
    return out


def pa05_disabled_privileged(w: World) -> list[Finding]:
    """A disabled account keeps no privileged or role group (leftover access if re-enabled)."""
    priv = set(w.cfg.privileged_builtin) | set(w.cfg.role_titles.values())
    out = []
    for a in w.accounts:
        if a.enabled:
            continue
        held = sorted(a.groups & priv)
        if held:
            out.append(Finding("PA-05", a.sam, HIGH, f"disabled account still in {held}"))
    return out


CHECKS: dict[str, Callable[[World], list[Finding]]] = {
    "LC-01": lc01_joiners,
    "LC-02": lc02_movers,
    "LC-03": lc03_leavers,
    "LC-04": lc04_orphans,
    "LC-05": lc05_managers,
    "PA-01": pa01_linux_admins,
    "PA-02": pa02_payment_roles,
    "PA-03": pa03_sod,
    "PA-04": pa04_builtin_admins,
    "PA-05": pa05_disabled_privileged,
}


def run_all(w: World, only: list[str] | None = None) -> list[Finding]:
    out: list[Finding] = []
    for cid, fn in CHECKS.items():
        if only is None or cid in only:
            out += fn(w)
    return sorted(out)
