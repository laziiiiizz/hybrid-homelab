"""Seeded synthetic HR feeds and messy directory snapshots for property tests and benchmarks.

Names, IDs and SIDs are invented; no real person or account is modelled.
"""

from __future__ import annotations

import random

from .data import Account, Person

DEPARTMENTS = ["Finance", "IT", "HR", "Operations", "Sales"]
TITLES = {
    "Finance": ["Financial Analyst", "Accounts Payable Clerk", "Payments Approver"],
    "IT": ["Systems Administrator", "Helpdesk Technician"],
    "HR": ["HR Generalist"],
    "Operations": ["Operations Coordinator"],
    "Sales": ["Account Executive"],
}


def _dn(sam: str, ou: str) -> str:
    return f"CN={sam}," + ",".join(f"OU={x}" for x in reversed(ou.split("/"))) + ",DC=corp,DC=lab"


def hr_feed(n: int, seed: int, leaver_rate: float = 0.15) -> list[Person]:
    rng = random.Random(seed)  # noqa: S311 - synthetic data only
    people: list[Person] = []
    managers: dict[str, str] = {}
    for d in DEPARTMENTS:
        eid = f"E{1000 + len(people):04d}"
        managers[d] = eid
        people.append(Person(eid, f"Manager {d}", d, f"{d} Manager", True, ""))
    while len(people) < n:
        d = rng.choice(DEPARTMENTS)
        eid = f"E{1000 + len(people):04d}"
        active = rng.random() >= leaver_rate
        people.append(Person(eid, f"Person {eid}", d, rng.choice(TITLES[d]), active, managers[d]))
    return people


def messy_directory(people: list[Person], seed: int, noise: float = 0.3) -> list[Account]:
    """A directory that drifted from HR in every way the checks know about."""
    rng = random.Random(seed + 1)  # noqa: S311
    accts: list[Account] = []
    depts = DEPARTMENTS
    for p in people:
        if rng.random() < noise / 3:
            continue  # joiner not created yet
        dept = rng.choice(depts) if rng.random() < noise else p.department
        groups = {f"GG-{dept}"}
        if rng.random() < noise:
            groups.add(
                rng.choice(["Linux-Admins", "Payments-Initiate", "Payments-Approve", "GG-Sales"])
            )
        if rng.random() < noise / 2:
            groups.add("VPN-Users")  # unmanaged: must survive
        ou = (
            rng.choice(["Corp/Users/" + dept, "Corp/Disabled"])
            if rng.random() < noise
            else f"Corp/Users/{dept}"
        )
        enabled = rng.random() >= noise / 2
        mgr = p.manager_id if rng.random() >= noise else ""
        accts.append(
            Account(
                p.employee_id,
                p.employee_id,
                enabled,
                _dn(p.employee_id, ou),
                mgr,
                frozenset(groups),
            )
        )
    for i in range(int(len(people) * noise / 5) + 1):
        sam = f"orphan{i}"
        accts.append(
            Account(sam, "", True, _dn(sam, "Corp/Users/Sales"), "", frozenset({"GG-Sales"}))
        )
    accts.append(
        Account(
            "svc-backup",
            "",
            True,
            _dn("svc-backup", "Corp/Servers"),
            "",
            frozenset({"Backup Operators"}),
        )
    )
    return accts
