"""Load the HR feed, a directory snapshot and review decisions through a column map.

The real IGA ad-proof headers are not confirmed yet, so every
logical field is read through `columns.json`. Change the map, not the code, once the headers arrive.
"""

from __future__ import annotations

import csv
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_COLUMNS: dict[str, dict[str, str]] = {
    "hr": {
        "employee_id": "EmployeeID",
        "name": "Name",
        "department": "Department",
        "title": "Title",
        "status": "Status",
        "manager_id": "ManagerID",
    },
    "ad": {
        "sam": "SamAccountName",
        "employee_id": "EmployeeID",
        "enabled": "Enabled",
        "dn": "DistinguishedName",
        "manager_sam": "Manager",
        "groups": "MemberOf",
    },
    "decisions": {
        "member_sam": "Member",
        "group": "Group",
        "decision": "Decision",
    },
}


class DataError(ValueError):
    pass


@dataclass(frozen=True)
class Person:
    employee_id: str
    name: str
    department: str
    title: str
    active: bool
    manager_id: str


@dataclass(frozen=True)
class Account:
    sam: str
    employee_id: str
    enabled: bool
    dn: str
    manager_sam: str
    groups: frozenset[str]

    @property
    def ou_path(self) -> str:
        return dn_to_ou_path(self.dn)


@dataclass(frozen=True)
class Decision:
    member_sam: str
    group: str
    decision: str  # KEEP or REVOKE


@dataclass
class Config:
    payment_group_owner: str = "HR"  # HR or MidPoint (README "Payment group ownership")
    users_ou: str = "Corp/Users"
    disabled_ou: str = "Corp/Disabled"
    role_titles: dict[str, str] = field(
        default_factory=lambda: {
            "Accounts Payable Clerk": "Payments-Initiate",
            "Payments Approver": "Payments-Approve",
            "Systems Administrator": "Linux-Admins",
        }
    )
    payment_groups: tuple[str, ...] = ("Payments-Initiate", "Payments-Approve")
    privileged_builtin: tuple[str, ...] = (
        "Domain Admins",
        "Enterprise Admins",
        "Schema Admins",
        "Administrators",
        "Account Operators",
        "Backup Operators",
        "Server Operators",
    )
    admin_allowlist: tuple[str, ...] = ()
    department_group_prefix: str = "GG-"

    def is_managed(self, group: str) -> bool:
        """Groups the HR sync owns, so a leaver must lose them."""
        if group.startswith(self.department_group_prefix):
            return True
        if group == "Linux-Admins":
            return True
        return group in self.payment_groups and self.payment_group_owner == "HR"


def dn_to_ou_path(dn: str) -> str:
    """CN=E1001,OU=Finance,OU=Users,OU=Corp,DC=corp,DC=lab -> Corp/Users/Finance."""
    parts = _split_dn(dn)
    ous = [p[3:] for p in parts if p.upper().startswith("OU=")]
    return "/".join(reversed(ous))


def _split_dn(dn: str) -> list[str]:
    out, cur, esc = [], "", False
    for ch in dn:
        if esc:
            cur += ch
            esc = False
        elif ch == "\\":
            cur += ch
            esc = True
        elif ch == ",":
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur.strip())
    return out


def load_columns(path: Path | None) -> dict[str, dict[str, str]]:
    if path is None or not path.exists():
        return DEFAULT_COLUMNS
    raw = json.loads(path.read_text(encoding="utf-8"))
    cols = {k: dict(v) for k, v in DEFAULT_COLUMNS.items()}
    for section, mapping in raw.items():
        if section not in cols:
            raise DataError(f"columns.json: unknown section {section}")
        unknown = set(mapping) - set(cols[section])
        if unknown:
            raise DataError(f"columns.json: unknown fields in {section}: {sorted(unknown)}")
        cols[section].update(mapping)
    return cols


def _rows(path: Path, need: dict[str, str]) -> list[dict[str, str]]:
    with path.open(newline="", encoding="utf-8-sig") as fh:
        reader = csv.DictReader(fh)
        headers = set(reader.fieldnames or [])
        missing = [h for h in need.values() if h not in headers]
        if missing:
            raise DataError(f"{path.name}: missing columns {missing}")
        rows = list(reader)
    return [{k: (r.get(v) or "").strip() for k, v in need.items()} for r in rows]


def _bool(value: str, where: str) -> bool:
    v = value.strip().lower()
    if v in ("true", "1", "yes"):
        return True
    if v in ("false", "0", "no"):
        return False
    raise DataError(f"{where}: not a boolean: {value!r}")


def load_hr(path: Path, cols: dict[str, dict[str, str]]) -> list[Person]:
    out, seen = [], set()
    for i, r in enumerate(_rows(path, cols["hr"]), 2):
        if not r["employee_id"]:
            raise DataError(f"{path.name} row {i}: empty employee id")
        if r["employee_id"] in seen:
            raise DataError(f"{path.name} row {i}: duplicate employee id {r['employee_id']}")
        seen.add(r["employee_id"])
        status = r["status"].lower()
        if status not in ("active", "terminated"):
            raise DataError(f"{path.name} row {i}: status must be Active or Terminated")
        out.append(
            Person(
                r["employee_id"],
                r["name"],
                r["department"],
                r["title"],
                status == "active",
                r["manager_id"],
            )
        )
    return out


def load_ad(path: Path, cols: dict[str, dict[str, str]]) -> list[Account]:
    out, seen = [], set()
    for i, r in enumerate(_rows(path, cols["ad"]), 2):
        sam = r["sam"]
        if not sam or sam.lower() in seen:
            raise DataError(f"{path.name} row {i}: empty or duplicate account {sam!r}")
        seen.add(sam.lower())
        groups = frozenset(g.strip() for g in r["groups"].split(";") if g.strip())
        out.append(
            Account(
                sam,
                r["employee_id"],
                _bool(r["enabled"], f"{path.name} row {i}"),
                r["dn"],
                r["manager_sam"],
                groups,
            )
        )
    return out


def load_decisions(path: Path, cols: dict[str, dict[str, str]]) -> list[Decision]:
    out = []
    for i, r in enumerate(_rows(path, cols["decisions"]), 2):
        d = r["decision"].upper()
        if d not in ("KEEP", "REVOKE"):
            raise DataError(f"{path.name} row {i}: decision must be KEEP or REVOKE")
        out.append(Decision(r["member_sam"], r["group"], d))
    return out


def load_config(path: Path | None) -> Config:
    cfg = Config()
    if path is None or not path.exists():
        return cfg
    raw: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    for key, value in raw.items():
        if not hasattr(cfg, key) or key.startswith("_"):
            raise DataError(f"config.json: unknown key {key}")
        current = getattr(cfg, key)
        setattr(cfg, key, tuple(value) if isinstance(current, tuple) else value)
    if cfg.payment_group_owner not in ("HR", "MidPoint"):
        raise DataError("config.json: payment_group_owner must be HR or MidPoint")
    return cfg
