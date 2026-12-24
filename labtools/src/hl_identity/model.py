"""Typed rows for the HR feed, directory export, group membership and account registry."""

from __future__ import annotations

import csv
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path

from hl_detect.errors import FixtureError

# HR columns follow the IGA interface hr-feed-schema.md (employees.csv).
HR_COLUMNS = (
    "empNo",
    "givenName",
    "familyName",
    "email",
    "department",
    "title",
    "managerEmpNo",
    "status",
    "hireDate",
    "terminationDate",
)
# Directory columns use Get-ADUser property names (assumed; not checked against a real export).
DIR_COLUMNS = (
    "SamAccountName",
    "SID",
    "Enabled",
    "EmployeeID",
    "whenCreated",
    "LastLogonDate",
    "PasswordLastSet",
    "PasswordNeverExpires",
    "AccountExpirationDate",
    "ServicePrincipalNames",
)
MEMBER_COLUMNS = ("GroupSID", "GroupName", "MemberSID")
# Lab convention proposal for non-human and break-glass accounts.
REGISTRY_COLUMNS = (
    "SamAccountName",
    "AccountType",
    "OwnerEmpNo",
    "ExpiresOn",
    "ApprovedPrivilegedGroups",
    "Purpose",
)
ACCOUNT_TYPES = ("service", "break-glass", "admin")
MAX_ROWS = 100_000


@dataclass(frozen=True)
class Employee:
    emp_no: str
    email: str
    manager: str | None
    status: str
    termination: date | None


@dataclass(frozen=True)
class Account:
    sam: str
    sid: str
    enabled: bool
    emp_no: str | None
    created: datetime
    last_logon: datetime | None
    password_never_expires: bool
    expires: datetime | None
    spns: tuple[str, ...]


@dataclass(frozen=True)
class Membership:
    group_sid: str
    group_name: str
    member_sid: str


@dataclass(frozen=True)
class RegistryEntry:
    sam: str
    account_type: str
    owner: str | None
    expires_on: date | None
    approved_groups: frozenset[str]


def read_csv(path: Path, columns: tuple[str, ...]) -> list[dict[str, str]]:
    if path.is_symlink() or not path.is_file():
        raise FixtureError(f"{path.name}: must be a regular file")
    # utf-8-sig accepts the BOM that Excel and Export-Csv -Encoding UTF8 write
    with path.open(newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        if tuple(reader.fieldnames or ()) != columns:
            raise FixtureError(f"{path.name}: columns must be exactly {list(columns)}")
        rows = []
        for i, row in enumerate(reader, start=2):
            if i > MAX_ROWS:
                raise FixtureError(f"{path.name}: more than {MAX_ROWS} rows")
            if None in row or any(v is None for v in row.values()):
                raise FixtureError(f"{path.name}:{i}: wrong number of fields")
            rows.append({k: v.strip() for k, v in row.items()})
        return rows


def _date(value: str, where: str) -> date | None:
    if not value:
        return None
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise FixtureError(f"{where}: bad date {value!r}") from exc


def _dt(value: str, where: str) -> datetime | None:
    if not value:
        return None
    if not value.endswith("Z"):
        raise FixtureError(f"{where}: timestamp must be UTC ending in Z")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise FixtureError(f"{where}: bad timestamp {value!r}") from exc


def _bool(value: str, where: str) -> bool:
    if value not in ("True", "False"):
        raise FixtureError(f"{where}: expected True or False, got {value!r}")
    return value == "True"


def load_employees(path: Path) -> dict[str, Employee]:
    out: dict[str, Employee] = {}
    for i, r in enumerate(read_csv(path, HR_COLUMNS), start=2):
        where = f"{path.name}:{i}"
        if not r["empNo"] or r["empNo"] in out:
            raise FixtureError(f"{where}: empNo missing or duplicated")
        if r["status"] not in ("Active", "Terminated"):
            raise FixtureError(f"{where}: status must be Active or Terminated")
        term = _date(r["terminationDate"], where)
        if (r["status"] == "Terminated") != (term is not None):
            raise FixtureError(f"{where}: terminationDate is set only when Terminated")
        hire = _date(r["hireDate"], where)
        if not r["givenName"] or not r["familyName"] or hire is None:
            raise FixtureError(f"{where}: givenName, familyName and hireDate are required")
        if term is not None and term < hire:
            raise FixtureError(f"{where}: terminationDate is before hireDate")
        out[r["empNo"]] = Employee(
            r["empNo"], r["email"], r["managerEmpNo"] or None, r["status"], term
        )
    _check_hr_feed(path.name, out)
    return out


def _check_hr_feed(name: str, emps: dict[str, Employee]) -> None:
    # rules from hr-feed-schema.md: unique email, managers exist, acyclic, active under active
    emails = [e.email.lower() for e in emps.values()]
    if any(not m for m in emails) or len(set(emails)) != len(emails):
        raise FixtureError(f"{name}: email missing or duplicated")
    for e in emps.values():
        if e.manager is None:
            continue
        mgr = emps.get(e.manager)
        if mgr is None:
            raise FixtureError(f"{name}: {e.emp_no} reports to unknown {e.manager}")
        if e.status == "Active" and mgr.status != "Active":
            raise FixtureError(f"{name}: active {e.emp_no} reports to inactive {e.manager}")
    for start in emps.values():
        seen = {start.emp_no}
        cur = start.manager
        while cur is not None:
            if cur in seen:
                raise FixtureError(f"{name}: reporting cycle through {start.emp_no}")
            seen.add(cur)
            cur = emps[cur].manager


def load_accounts(path: Path) -> dict[str, Account]:
    out: dict[str, Account] = {}
    for i, r in enumerate(read_csv(path, DIR_COLUMNS), start=2):
        where = f"{path.name}:{i}"
        if not r["SID"].startswith("S-1-5-21-") or r["SID"] in out:
            raise FixtureError(f"{where}: SID missing, not a domain SID, or duplicated")
        created = _dt(r["whenCreated"], where)
        if created is None:
            raise FixtureError(f"{where}: whenCreated required")
        out[r["SID"]] = Account(
            sam=r["SamAccountName"],
            sid=r["SID"],
            enabled=_bool(r["Enabled"], where),
            emp_no=r["EmployeeID"] or None,
            created=created,
            last_logon=_dt(r["LastLogonDate"], where),
            password_never_expires=_bool(r["PasswordNeverExpires"], where),
            expires=_dt(r["AccountExpirationDate"], where),
            spns=_spns(r["ServicePrincipalNames"], where),
        )
    return out


def _spns(value: str, where: str) -> tuple[str, ...]:
    # a plain Export-Csv writes the collection's type name instead of the values
    if "ADPropertyValueCollection" in value or value.startswith("Microsoft."):
        raise FixtureError(
            f"{where}: ServicePrincipalNames holds a type name; join values with ';'"
        )
    return tuple(s for s in value.split(";") if s)


def load_memberships(path: Path) -> list[Membership]:
    rows = read_csv(path, MEMBER_COLUMNS)
    out = [Membership(r["GroupSID"], r["GroupName"], r["MemberSID"]) for r in rows]
    if len(set(out)) != len(out):
        raise FixtureError(f"{path.name}: duplicate membership rows")
    return out


def load_registry(path: Path) -> dict[str, RegistryEntry]:
    out: dict[str, RegistryEntry] = {}
    for i, r in enumerate(read_csv(path, REGISTRY_COLUMNS), start=2):
        where = f"{path.name}:{i}"
        if r["AccountType"] not in ACCOUNT_TYPES:
            raise FixtureError(f"{where}: AccountType must be one of {ACCOUNT_TYPES}")
        key = r["SamAccountName"].lower()  # SamAccountName is case-insensitive in AD
        if key in out:
            raise FixtureError(f"{where}: duplicate SamAccountName")
        out[key] = RegistryEntry(
            key,
            r["AccountType"],
            r["OwnerEmpNo"] or None,
            _date(r["ExpiresOn"], where),
            frozenset(s for s in r["ApprovedPrivilegedGroups"].split(";") if s),
        )
    return out
