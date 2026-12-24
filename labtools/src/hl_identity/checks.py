"""Identity hygiene and privileged-access checks. Each check returns findings; none change data.

Group checks use effective (transitive) membership, so access through a nested group counts.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, time, timedelta

from hl_detect.privileged import is_privileged_windows_sid

from .graph import effective_members
from .model import Account, Employee, Membership, RegistryEntry


@dataclass(frozen=True)
class Finding:
    check_id: str
    severity: str
    subject: str
    detail: str


@dataclass(frozen=True)
class Access:
    group_sid: str
    group_name: str
    via: tuple[str, ...]  # nesting path; () for direct membership


@dataclass(frozen=True)
class Dataset:
    employees: dict[str, Employee]
    accounts: dict[str, Account]
    memberships: list[Membership]
    registry: dict[str, RegistryEntry]
    as_of: date
    stale_days: int = 90
    never_logon_grace_days: int = 30
    watched_group_sids: frozenset[str] = frozenset()
    extra_privileged_sids: frozenset[str] = frozenset()
    access_of: dict[str, list[Access]] = field(init=False, compare=False)
    group_sids: frozenset[str] = field(init=False, compare=False)

    def __post_init__(self) -> None:
        names = {m.group_sid: m.group_name for m in self.memberships}
        eff = effective_members((m.group_sid, m.member_sid) for m in self.memberships)
        idx: dict[str, list[Access]] = defaultdict(list)
        for group, members in eff.items():
            for member, path in members.items():
                via = tuple(names.get(g, g) for g in path[1:])
                idx[member].append(Access(group, names.get(group, group), via))
        object.__setattr__(
            self, "access_of", {k: sorted(v, key=lambda a: a.group_sid) for k, v in idx.items()}
        )
        object.__setattr__(self, "group_sids", frozenset(names))

    @property
    def as_of_dt(self) -> datetime:
        return datetime.combine(self.as_of, time(0, 0), tzinfo=UTC)

    def privileged(self, group_sid: str) -> bool:
        return is_privileged_windows_sid(group_sid, self.extra_privileged_sids)

    def is_terminated(self, emp_no: str | None) -> bool:
        e = self.employees.get(emp_no or "")
        return (
            e is not None
            and e.status == "Terminated"
            and (e.termination is None or e.termination <= self.as_of)
        )

    def is_active_employee(self, emp_no: str | None) -> bool:
        e = self.employees.get(emp_no or "")
        return e is not None and not self.is_terminated(emp_no)

    def reg(self, a: Account) -> RegistryEntry | None:
        return self.registry.get(a.sam.lower())

    def non_human(self, a: Account) -> bool:
        r = self.reg(a)
        return bool(a.spns) or (r is not None and r.account_type != "admin")

    def live(self, a: Account) -> bool:
        # an account past AccountExpirationDate cannot log on even if Enabled is True
        return a.enabled and (a.expires is None or a.expires > self.as_of_dt)


def _via(acc: Access) -> str:
    return f" via {' > '.join(acc.via)}" if acc.via else ""


def leaver_enabled(ds: Dataset) -> list[Finding]:
    return [
        Finding("IAM-001", "high", a.sam, f"empNo {a.emp_no} terminated; account still enabled")
        for a in ds.accounts.values()
        if ds.live(a) and ds.is_terminated(a.emp_no)
    ]


def leaver_retains_access(ds: Dataset) -> list[Finding]:
    out = []
    for a in ds.accounts.values():
        if not ds.is_terminated(a.emp_no):
            continue
        for acc in ds.access_of.get(a.sid, []):
            if ds.privileged(acc.group_sid) or acc.group_sid in ds.watched_group_sids:
                out.append(
                    Finding(
                        "IAM-002",
                        "high",
                        a.sam,
                        f"terminated; still in {acc.group_name}{_via(acc)}",
                    )
                )
    return out


def orphan_account(ds: Dataset) -> list[Finding]:
    return [
        Finding(
            "IAM-003",
            "medium",
            a.sam,
            "enabled human account with no matching HR record"
            if a.emp_no is None
            else f"EmployeeID {a.emp_no} not in HR feed",
        )
        for a in ds.accounts.values()
        if ds.live(a) and not ds.non_human(a) and a.emp_no not in ds.employees
    ]


def stale_account(ds: Dataset) -> list[Finding]:
    out = []
    for a in ds.accounts.values():
        r = ds.reg(a)
        # break-glass accounts are meant to sit unused
        if not ds.live(a) or (r is not None and r.account_type == "break-glass"):
            continue
        if a.last_logon is None:
            if ds.as_of_dt - a.created > timedelta(days=ds.never_logon_grace_days):
                out.append(
                    Finding("IAM-004", "low", a.sam, f"never logged on; created {a.created.date()}")
                )
        elif ds.as_of_dt - a.last_logon > timedelta(days=ds.stale_days):
            out.append(
                Finding(
                    "IAM-004",
                    "low",
                    a.sam,
                    f"last logon {a.last_logon.date()} > {ds.stale_days} days",
                )
            )
    return out


def human_password_never_expires(ds: Dataset) -> list[Finding]:
    return [
        Finding("IAM-005", "medium", a.sam, "human account with PasswordNeverExpires")
        for a in ds.accounts.values()
        if ds.live(a) and a.password_never_expires and not ds.non_human(a)
    ]


def service_account_governance(ds: Dataset) -> list[Finding]:
    out = []
    for a in ds.accounts.values():
        if not ds.live(a) or not ds.non_human(a):
            continue
        r = ds.reg(a)
        if r is None:
            out.append(Finding("IAM-006", "high", a.sam, "has SPNs but no registry entry"))
            continue
        problems = []
        if r.owner is None:
            problems.append("no owner")
        elif not ds.is_active_employee(r.owner):
            problems.append(f"owner {r.owner} not active in HR")
        if r.account_type == "service":
            if r.expires_on is None:
                problems.append("no review/expiry date")
            elif r.expires_on < ds.as_of:
                problems.append(f"expired {r.expires_on}")
        if problems:
            out.append(Finding("IAM-006", "high", a.sam, "; ".join(problems)))
    return out


def _approval_problem(ds: Dataset, r: RegistryEntry | None, group_sid: str) -> str | None:
    if r is None or group_sid not in r.approved_groups:
        return "without registry approval"
    if r.expires_on is not None and r.expires_on < ds.as_of:
        return f"approval expired {r.expires_on}"
    if not ds.is_active_employee(r.owner):
        return f"approval owner {r.owner} not active"
    return None


def unapproved_privileged(ds: Dataset) -> list[Finding]:
    out = []
    for member, accesses in sorted(ds.access_of.items()):
        if member in ds.group_sids:
            continue  # nested groups are judged through their members
        a = ds.accounts.get(member)
        sam = a.sam if a else member
        for acc in accesses:
            if not ds.privileged(acc.group_sid):
                continue
            problem = _approval_problem(ds, ds.reg(a) if a else None, acc.group_sid)
            if problem:
                out.append(
                    Finding("IAM-007", "high", sam, f"in {acc.group_name}{_via(acc)} {problem}")
                )
    return out


def spn_in_privileged(ds: Dataset) -> list[Finding]:
    out = []
    for a in ds.accounts.values():
        if not a.spns:
            continue
        for acc in ds.access_of.get(a.sid, []):
            if ds.privileged(acc.group_sid):
                out.append(
                    Finding(
                        "IAM-008",
                        "high",
                        a.sam,
                        f"account with SPN in {acc.group_name}{_via(acc)}: offline "
                        "ticket cracking would yield privileged rights",
                    )
                )
    return out


def dangling_membership(ds: Dataset) -> list[Finding]:
    return [
        Finding(
            "IAM-009",
            "medium",
            m.member_sid,
            f"member of {m.group_name} but not in the directory export",
        )
        for m in ds.memberships
        if m.member_sid not in ds.accounts and m.member_sid not in ds.group_sids
    ]


def shared_employee_id(ds: Dataset) -> list[Finding]:
    by_emp: dict[str, list[Account]] = defaultdict(list)
    for a in ds.accounts.values():
        r = ds.reg(a)
        # a registered admin account legitimately shares its owner's EmployeeID
        if a.emp_no and ds.live(a) and not (r and r.account_type == "admin"):
            by_emp[a.emp_no].append(a)
    return [
        Finding(
            "IAM-010",
            "medium",
            a.sam,
            f"EmployeeID {emp} shared by {', '.join(sorted(x.sam for x in accts))}",
        )
        for emp, accts in sorted(by_emp.items())
        if len(accts) > 1
        for a in accts
    ]


CHECKS: tuple[tuple[str, str, Callable[[Dataset], list[Finding]]], ...] = (
    ("IAM-001", "Terminated employee's account still enabled", leaver_enabled),
    (
        "IAM-002",
        "Terminated employee still in a privileged or watched group (incl. nested)",
        leaver_retains_access,
    ),
    ("IAM-003", "Enabled human account with no HR record (orphan)", orphan_account),
    ("IAM-004", "Enabled account stale or never used", stale_account),
    ("IAM-005", "Human account with a non-expiring password", human_password_never_expires),
    (
        "IAM-006",
        "Service account without active owner or current expiry",
        service_account_governance,
    ),
    (
        "IAM-007",
        "Privileged membership (incl. nested) without a current, owned approval",
        unapproved_privileged,
    ),
    ("IAM-008", "Account with SPN in a privileged group (incl. nested)", spn_in_privileged),
    ("IAM-009", "Group member missing from the directory export", dangling_membership),
    ("IAM-010", "Two live non-admin accounts share one EmployeeID", shared_employee_id),
)


def run_checks(ds: Dataset) -> list[Finding]:
    findings = [f for _, _, fn in CHECKS for f in fn(ds)]
    return sorted(findings, key=lambda f: (f.check_id, f.subject, f.detail))
