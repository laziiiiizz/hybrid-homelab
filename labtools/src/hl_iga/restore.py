"""RS checks: did a Recycle Bin restore bring the account back as it was?

Runbook: restore-deleted-user.md.
Compares directory snapshots taken before the deletion, optionally while deleted, and after the
restore. The runbook's close step ("enabled, in its old OU and in its old groups") as checks, plus
two it implies: nothing else changed, and a leaver was not restored.
"""

from __future__ import annotations

from .checks import CRITICAL, HIGH, MEDIUM, Finding
from .data import Account, Person, dn_to_ou_path


def _by_sam(accounts: list[Account]) -> dict[str, Account]:
    return {a.sam.lower(): a for a in accounts}


def check(
    sams: list[str],
    before: list[Account],
    after: list[Account],
    deleted: list[Account] | None = None,
    people: list[Person] | None = None,
) -> list[Finding]:
    out: list[Finding] = []
    b, a = _by_sam(before), _by_sam(after)
    d = _by_sam(deleted) if deleted is not None else None
    hr = {p.employee_id: p for p in people} if people is not None else None
    wanted = {s.lower() for s in sams}
    for sam in sams:
        key = sam.lower()
        old = b.get(key)
        if old is None:
            out.append(
                Finding("RS-01", sam, HIGH, "not in the before snapshot; nothing to compare")
            )
            continue
        if d is not None and key in d:
            out.append(
                Finding("RS-05", sam, MEDIUM, "still present in the deleted snapshot; no deletion")
            )
        new = a.get(key)
        if new is None:
            out.append(Finding("RS-01", sam, CRITICAL, "missing after the restore"))
            continue
        if new.enabled != old.enabled:
            out.append(Finding("RS-02", sam, HIGH, f"enabled was {old.enabled}, now {new.enabled}"))
        if dn_to_ou_path(new.dn).lower() != dn_to_ou_path(old.dn).lower():
            out.append(
                Finding(
                    "RS-02",
                    sam,
                    HIGH,
                    f"OU was {dn_to_ou_path(old.dn)}, now {dn_to_ou_path(new.dn)}",
                )
            )
        if new.employee_id != old.employee_id or new.manager_sam.lower() != old.manager_sam.lower():
            out.append(Finding("RS-02", sam, MEDIUM, "EmployeeID or Manager changed"))
        lost, extra = sorted(old.groups - new.groups), sorted(new.groups - old.groups)
        if lost:
            out.append(Finding("RS-03", sam, HIGH, f"groups not restored: {', '.join(lost)}"))
        if extra:
            out.append(Finding("RS-03", sam, CRITICAL, f"groups added: {', '.join(extra)}"))
        if hr is not None:
            person = hr.get(old.employee_id)
            if person is not None and not person.active:
                out.append(
                    Finding("RS-06", sam, HIGH, "restored a leaver; the runbook says ask HR first")
                )
    for key in sorted(set(b) | set(a)):
        if key in wanted:
            continue
        if b.get(key) != a.get(key):
            what = "appeared" if key not in b else "disappeared" if key not in a else "changed"
            out.append(Finding("RS-04", key, HIGH, f"another account {what} during the restore"))
    return sorted(out)
