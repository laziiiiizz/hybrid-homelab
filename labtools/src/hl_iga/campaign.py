"""Access certification (review) campaigns over the directory as built.

generate(): one item per membership of a reviewable group (role groups, payment groups,
built-in privileged groups). Reviewer is the member's HR manager; privileged built-ins go to
the security reviewer; nobody reviews their own access (such items go to the security
reviewer); accounts with no HR record go to the group's owner or stay UNASSIGNED.
validate(): every item decided once, by its reviewer, KEEP or REVOKE; KEEP on a privileged or
separation-of-duties item needs a justification; UNASSIGNED items block completion. The REVOKE
decisions export in the decisions.csv shape that `hl_iga proof` (RV-01) checks afterwards.
"""

from __future__ import annotations

import csv
import hashlib
import io
from dataclasses import dataclass

from .checks import World

UNASSIGNED = "UNASSIGNED"


@dataclass(frozen=True)
class Item:
    item_id: str
    member_sam: str
    group: str
    reviewer: str
    privileged: bool
    sod_conflict: bool


@dataclass(frozen=True)
class Decision:
    item_id: str
    reviewer: str
    decision: str
    justification: str = ""


def _reviewable(w: World) -> set[str]:
    return (
        set(w.cfg.role_titles.values()) | set(w.cfg.payment_groups) | set(w.cfg.privileged_builtin)
    )


def _manager_sam(w: World, emp_id: str) -> str | None:
    p = w.by_emp.get(emp_id)
    if p is None or not p.manager_id:
        return None
    accts = [a for a in w.acct_by_emp.get(p.manager_id, []) if a.enabled]
    return sorted(a.sam for a in accts)[0] if accts else None


def generate(
    w: World, campaign_id: str, security_reviewer: str, group_owners: dict[str, str] | None = None
) -> list[Item]:
    owners = group_owners or {}
    sod_a, sod_b = w.cfg.payment_groups
    items = []
    for a in sorted(w.accounts, key=lambda x: x.sam.lower()):
        for g in sorted(a.groups & _reviewable(w)):
            privileged = g in w.cfg.privileged_builtin
            sod = {sod_a, sod_b} <= a.groups and g in (sod_a, sod_b)
            p = w.person_of(a)
            if privileged:
                reviewer = security_reviewer
            elif p is not None:
                reviewer = _manager_sam(w, p.employee_id) or security_reviewer
            else:
                reviewer = owners.get(g, UNASSIGNED)
            if reviewer.lower() == a.sam.lower():
                reviewer = (
                    security_reviewer if security_reviewer.lower() != a.sam.lower() else UNASSIGNED
                )
            digest = hashlib.sha256(f"{campaign_id}|{a.sam.lower()}|{g}".encode()).hexdigest()[:10]
            items.append(Item(f"{campaign_id}-{digest}", a.sam, g, reviewer, privileged, sod))
    return items


def validate(items: list[Item], decisions: list[Decision]) -> list[str]:
    problems = []
    by_id = {i.item_id: i for i in items}
    seen: set[str] = set()
    for d in decisions:
        it = by_id.get(d.item_id)
        if it is None:
            problems.append(f"{d.item_id}: decision for an item not in the campaign")
            continue
        if d.item_id in seen:
            problems.append(f"{d.item_id}: decided more than once")
            continue
        seen.add(d.item_id)
        if d.reviewer.lower() != it.reviewer.lower():
            problems.append(f"{d.item_id}: decided by {d.reviewer}, assigned to {it.reviewer}")
        if d.reviewer.lower() == it.member_sam.lower():
            problems.append(f"{d.item_id}: self-review")
        if d.decision not in ("KEEP", "REVOKE"):
            problems.append(f"{d.item_id}: decision must be KEEP or REVOKE")
        elif (
            d.decision == "KEEP"
            and (it.privileged or it.sod_conflict)
            and not d.justification.strip()
        ):
            why = "separation-of-duties conflict" if it.sod_conflict else "privileged access"
            problems.append(f"{d.item_id}: KEEP on {why} needs a justification")
    for it in items:
        if it.reviewer == UNASSIGNED:
            problems.append(f"{it.item_id}: no reviewer for {it.member_sam} in {it.group}")
        elif it.item_id not in seen:
            problems.append(f"{it.item_id}: not decided")
    return sorted(problems)


def decisions_csv(items: list[Item], decisions: list[Decision]) -> str:
    """The RV-01 input: Member, Group, Decision."""
    by_id = {i.item_id: i for i in items}
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["Member", "Group", "Decision"])
    for d in sorted(decisions, key=lambda x: x.item_id):
        it = by_id[d.item_id]
        w.writerow([it.member_sam, it.group, d.decision])
    return buf.getvalue()


def items_csv(items: list[Item]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["ItemID", "Member", "Group", "Reviewer", "Privileged", "SoDConflict"])
    for i in items:
        w.writerow(
            [
                i.item_id,
                _safe(i.member_sam),
                _safe(i.group),
                _safe(i.reviewer),
                i.privileged,
                i.sod_conflict,
            ]
        )
    return buf.getvalue()


def _safe(v: str) -> str:
    # a reviewer opens this in a spreadsheet: neutralize formula injection
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v
