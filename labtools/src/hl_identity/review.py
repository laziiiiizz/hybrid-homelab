"""Access review campaign: generate rows for privileged and watched groups, validate decisions,
and turn REVOKE decisions into revocations for revocation.verify."""

from __future__ import annotations

import csv
import hashlib
import io
from dataclasses import dataclass
from datetime import datetime

from hl_detect.errors import FixtureError

from .checks import Dataset
from .revocation import Revocation

REVIEW_COLUMNS = (
    "ReviewID",
    "ReviewerEmpNo",
    "MemberSID",
    "SamAccountName",
    "GroupSID",
    "GroupName",
    "Privileged",
    "LastLogonDate",
    "Decision",
    "Reason",
)
DECISIONS = ("KEEP", "REVOKE")


FORMULA_START = ("=", "+", "-", "@", "\t", "\r")
MAX_REVIEW_BYTES = 5_000_000


def _review_id(ds: Dataset, group_sid: str, member_sid: str) -> str:
    # campaign date in the id, so last quarter's file cannot be replayed against this one
    raw = f"{group_sid}|{member_sid}"
    return f"R-{ds.as_of.isoformat()}-" + hashlib.sha256(raw.encode()).hexdigest()[:12]


def holder(ds: Dataset, member_sid: str) -> str | None:
    """The person who holds the access: the employee, or the owner of an admin account."""
    a = ds.accounts.get(member_sid)
    if a is None:
        return None
    reg = ds.reg(a)
    if reg is not None and reg.account_type == "admin":
        return reg.owner
    return a.emp_no


def _manager(ds: Dataset, emp_no: str | None) -> str:
    emp = ds.employees.get(emp_no or "")
    return emp.manager if emp and emp.manager else "UNASSIGNED"


def _reviewer(ds: Dataset, member_sid: str) -> str:
    a = ds.accounts.get(member_sid)
    if a is None:
        return "UNASSIGNED"
    reg = ds.reg(a)
    if reg is not None and reg.account_type != "admin":
        return reg.owner or "UNASSIGNED"  # service and break-glass: the owner certifies
    return _manager(ds, holder(ds, member_sid))


def _cell(value: str) -> str:
    # stop spreadsheet formula execution when a reviewer opens the file
    return "'" + value if value.startswith(FORMULA_START) else value


def generate(ds: Dataset) -> list[dict[str, str]]:
    rows = []
    for m in ds.memberships:
        privileged = ds.privileged(m.group_sid)
        if not privileged and m.group_sid not in ds.watched_group_sids:
            continue
        a = ds.accounts.get(m.member_sid)
        rows.append(
            {
                "ReviewID": _review_id(ds, m.group_sid, m.member_sid),
                "ReviewerEmpNo": _reviewer(ds, m.member_sid),
                "MemberSID": m.member_sid,
                "SamAccountName": a.sam if a else "",
                "GroupSID": m.group_sid,
                "GroupName": m.group_name,
                "Privileged": str(privileged),
                "LastLogonDate": a.last_logon.isoformat().replace("+00:00", "Z")
                if a and a.last_logon
                else "",
                "Decision": "",
                "Reason": "",
            }
        )
    return sorted(rows, key=lambda r: (r["GroupName"], r["SamAccountName"], r["MemberSID"]))


def to_csv(rows: list[dict[str, str]]) -> str:
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=REVIEW_COLUMNS, lineterminator="\n")
    w.writeheader()
    w.writerows({k: _cell(v) for k, v in r.items()} for r in rows)
    return buf.getvalue()


@dataclass(frozen=True)
class ReviewResult:
    errors: tuple[str, ...]
    revocations: tuple[Revocation, ...]

    @property
    def ok(self) -> bool:
        return not self.errors


def validate(ds: Dataset, completed: list[dict[str, str]], decided_at: datetime) -> ReviewResult:
    expected = {r["ReviewID"]: r for r in generate(ds)}
    errors: list[str] = []
    seen: set[str] = set()
    revocations = []
    for r in completed:
        rid = r.get("ReviewID", "")
        if rid in seen:
            errors.append(f"{rid}: duplicate row")
            continue
        seen.add(rid)
        exp = expected.get(rid)
        if exp is None:
            errors.append(f"{rid}: not part of this campaign")
            continue
        # identity columns must not be edited by the reviewer
        for col in ("ReviewerEmpNo", "MemberSID", "GroupSID"):
            if r.get(col) != exp[col]:
                errors.append(f"{rid}: {col} changed")
        decision, reason = r.get("Decision") or "", (r.get("Reason") or "").strip()
        if decision not in DECISIONS:
            errors.append(f"{rid}: Decision must be KEEP or REVOKE")
            continue
        reviewer = exp["ReviewerEmpNo"]
        if reviewer == "UNASSIGNED":
            errors.append(f"{rid}: no reviewer could be assigned; decision not accepted")
        elif holder(ds, exp["MemberSID"]) == reviewer:
            errors.append(f"{rid}: self-review")
        elif ds.is_terminated(reviewer) or reviewer not in ds.employees:
            errors.append(f"{rid}: reviewer {reviewer} is not an active employee")
        if decision == "KEEP" and exp["Privileged"] == "True" and not reason:
            errors.append(f"{rid}: KEEP on a privileged group needs a reason")
        if decision == "REVOKE":
            revocations.append(Revocation(rid, exp["MemberSID"], exp["GroupSID"], decided_at))
    for rid in expected.keys() - seen:
        errors.append(f"{rid}: no decision recorded")
    if errors:
        # an invalid campaign yields no revocations: fix the file, then validate again
        return ReviewResult(tuple(sorted(errors)), ())
    return ReviewResult((), tuple(revocations))


def parse_completed(text: str) -> list[dict[str, str]]:
    if len(text) > MAX_REVIEW_BYTES:
        raise FixtureError("review file too large")
    reader = csv.DictReader(io.StringIO(text.removeprefix("\ufeff")))
    if tuple(reader.fieldnames or ()) != REVIEW_COLUMNS:
        raise FixtureError(f"review file columns must be exactly {list(REVIEW_COLUMNS)}")
    return [{k: (v or "") for k, v in r.items() if k is not None} for r in reader]
