"""Generate fixtures/identity deterministically. Fictional people, example.com, synthetic SIDs.

Run: python tools/make_identity_fixtures.py [--check]
"""

from __future__ import annotations

import csv
import io
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "fixtures" / "identity"
DOM = "S-1-5-21-1111111111-2222222222-3333333333"
DA, PAY, PRN, NEST = f"{DOM}-512", f"{DOM}-1201", f"{DOM}-1105", f"{DOM}-1300"
AS_OF = "2026-03-01"

EMPLOYEES = [
    # empNo, given, family, dept, title, manager, status, hire, termination
    (
        "E1001",
        "Ava",
        "Garcia",
        "Finance",
        "Accounts Payable Clerk",
        "E1003",
        "Active",
        "2019-02-01",
        "",
    ),
    (
        "E1002",
        "Ben",
        "Okafor",
        "Finance",
        "Payments Analyst",
        "E1003",
        "Terminated",
        "2020-05-11",
        "2026-02-15",
    ),
    ("E1003", "Cara", "Lind", "Finance", "Controller", "", "Active", "2015-09-01", ""),
    ("E1004", "Dev", "Patel", "IT", "Systems Engineer", "E1006", "Active", "2021-03-15", ""),
    ("E1005", "Eli", "Moreau", "Operations", "Operations Manager", "", "Active", "2016-01-04", ""),
    ("E1006", "Fay", "Chen", "IT", "IT Manager", "", "Active", "2014-07-01", ""),
    (
        "E1007",
        "Gus",
        "Ruiz",
        "IT",
        "Systems Administrator",
        "E1006",
        "Terminated",
        "2018-10-01",
        "2026-01-10",
    ),
    ("E1008", "Hana", "Sato", "HR", "HR Manager", "", "Active", "2026-02-16", ""),
    (
        "E1009",
        "Ivo",
        "Novak",
        "Finance",
        "Treasury Analyst",
        "E1003",
        "Terminated",
        "2022-04-01",
        "2026-03-15",
    ),
]

ACCOUNTS = [
    # sam, rid, enabled, emp, created, last_logon, pne, spns
    ("a.garcia", 1501, True, "E1001", "2019-02-01", "2026-02-27", False, ""),
    ("b.okafor", 1502, True, "E1002", "2020-05-11", "2026-02-14", False, ""),
    ("c.lind", 1503, True, "E1003", "2015-09-01", "2026-02-28", True, ""),
    ("d.patel", 1504, True, "E1004", "2021-03-15", "2026-02-28", False, ""),
    ("adm.dpatel", 1505, True, "E1004", "2021-03-15", "2026-02-20", False, ""),
    ("g.ruiz", 1506, False, "E1007", "2018-10-01", "2026-01-09", False, ""),
    ("i.novak", 1507, True, "E1009", "2022-04-01", "2026-02-25", False, ""),
    ("x.temp", 1508, True, "", "2025-11-01", "2026-02-20", False, ""),
    ("e.moreau", 1509, True, "E1005", "2016-01-04", "2025-10-01", False, ""),
    ("h.sato", 1510, True, "E1008", "2026-02-20", "", False, ""),
    ("f.chen", 1511, True, "E1006", "2025-12-01", "", False, ""),
    ("hana.s", 1512, True, "E1008", "2026-02-21", "2026-02-27", False, ""),
    (
        "svc-sql",
        1601,
        True,
        "",
        "2023-01-10",
        "2026-02-28",
        True,
        "MSSQLSvc/sql01.lab.example:1433",
    ),
    ("svc-backup", 1602, True, "", "2023-01-10", "2026-02-28", True, "BackupSvc/bkp01.lab.example"),
    ("svc-web", 1603, True, "", "2023-06-01", "2026-02-28", True, "HTTP/web01.lab.example"),
    ("svc-report", 1604, True, "", "2024-02-01", "2026-02-27", True, "HTTP/rpt01.lab.example"),
    ("bg-admin", 1605, True, "", "2025-06-01", "", True, ""),
]

REGISTRY = [
    # sam, type, owner, expires, approved groups, purpose
    ("adm.dpatel", "admin", "E1004", "2026-09-30", DA, "Separate admin account for E1004"),
    ("svc-sql", "service", "E1006", "2026-12-31", "", "SQL engine"),
    ("svc-backup", "service", "E1007", "2026-06-30", "", "Nightly backup job"),
    ("svc-report", "service", "E1004", "2026-01-31", "", "Report server"),
    ("bg-admin", "break-glass", "E1006", "", DA, "Emergency domain access, sealed"),
]

MEMBERS = [
    (PAY, "payment-approvers", f"{DOM}-1501"),
    (PAY, "payment-approvers", f"{DOM}-1502"),
    (PAY, "payment-approvers", f"{DOM}-1999"),
    (PRN, "lab-printers", f"{DOM}-1501"),
    (DA, "Domain Admins", f"{DOM}-1504"),
    (DA, "Domain Admins", f"{DOM}-1505"),
    (DA, "Domain Admins", f"{DOM}-1506"),
    (DA, "Domain Admins", f"{DOM}-1603"),
    (DA, "Domain Admins", f"{DOM}-1605"),
    (DA, "Domain Admins", NEST),
    (NEST, "it-tier0", f"{DOM}-1507"),
]

# hand-written, not computed: the checks must reproduce exactly this
EXPECTED = [
    ("IAM-001", "b.okafor"),
    ("IAM-002", "b.okafor"),
    ("IAM-002", "g.ruiz"),
    ("IAM-003", "x.temp"),
    ("IAM-004", "e.moreau"),
    ("IAM-004", "f.chen"),
    ("IAM-005", "c.lind"),
    ("IAM-006", "svc-backup"),
    ("IAM-006", "svc-report"),
    ("IAM-006", "svc-web"),
    ("IAM-007", "d.patel"),
    ("IAM-007", "g.ruiz"),
    ("IAM-007", "i.novak"),
    ("IAM-007", "svc-web"),
    ("IAM-008", "svc-web"),
    ("IAM-009", f"{DOM}-1999"),
    ("IAM-010", "h.sato"),
    ("IAM-010", "hana.s"),
]

T = "2026-03-02T{}:00Z"
SNAPSHOTS: dict[str, list[tuple[str, int | str]]] = {
    # taken_at -> direct membership rows (group, member rid or nested group sid)
    T.format("08:00"): [
        (DA, 1504),
        (DA, 1505),
        (DA, 1506),
        (DA, 1509),
        (DA, NEST),
        (NEST, 1509),
        (PAY, 1501),
        (PAY, 1502),
        (PAY, 1503),
        (PRN, 1501),
    ],
    T.format("10:00"): [
        (DA, 1504),
        (DA, 1505),
        (DA, NEST),
        (NEST, 1509),
        (PAY, 1501),
        (PAY, 1502),
        (PAY, 1503),
        (PRN, 1501),
    ],
    T.format("11:00"): [(DA, 1504), (DA, 1505), (DA, NEST), (NEST, 1509), (PAY, 1501), (PRN, 1501)],
    T.format("12:00"): [
        (DA, 1504),
        (DA, NEST),
        (NEST, 1509),
        (PAY, 1501),
        (PAY, 1502),
        (PRN, 1501),
    ],
}
REVOCATIONS = [
    # id, member rid, group, decided_at, expected verdict
    ("RV-1", 1501, PRN, "2026-03-02T09:00:00Z", "NOT_APPLIED"),
    ("RV-2", 1502, PAY, "2026-03-02T09:45:00Z", "RESTORED"),
    ("RV-3", 1506, DA, "2026-03-02T09:30:00Z", "APPLIED_AND_HELD"),
    ("RV-4", 1504, DA, "2026-03-02T12:30:00Z", "PENDING"),
    ("RV-5", 1503, PAY, "2026-03-02T10:45:00Z", "APPLIED_AND_HELD"),
    ("RV-6", 1505, DA, "2026-03-02T11:30:00Z", "PENDING"),
    ("RV-7", 1501, f"{DOM}-1777", "2026-03-02T09:00:00Z", "UNKNOWN_TARGET"),
    ("RV-8", 1508, DA, "2026-03-02T09:00:00Z", "NO_BASELINE"),
    ("RV-9", 1509, DA, "2026-03-02T09:00:00Z", "STILL_EFFECTIVE"),
]


def _sid(x: int | str) -> str:
    return x if isinstance(x, str) else f"{DOM}-{x}"


def _csv(header: tuple[str, ...], rows: list[tuple[object, ...]]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(header)
    w.writerows(rows)
    return buf.getvalue()


def _ts(d: str) -> str:
    return f"{d}T09:00:00Z" if d else ""


def render() -> dict[Path, str]:
    from_hr = [
        (e, g, f, f"{g.lower()}.{f.lower()}@example.com", d, t, m, s, h, x)
        for e, g, f, d, t, m, s, h, x in EMPLOYEES
    ]
    files = {
        OUT / "employees.csv": _csv(
            (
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
            ),
            list(from_hr),
        ),
        OUT / "directory_users.csv": _csv(
            (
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
            ),
            [
                (s, f"{DOM}-{r}", str(en), emp, _ts(c), _ts(ll), _ts(c), str(p), "", spn)
                for s, r, en, emp, c, ll, p, spn in ACCOUNTS
            ],
        ),
        OUT / "group_members.csv": _csv(("GroupSID", "GroupName", "MemberSID"), list(MEMBERS)),
        OUT / "account_registry.csv": _csv(
            (
                "SamAccountName",
                "AccountType",
                "OwnerEmpNo",
                "ExpiresOn",
                "ApprovedPrivilegedGroups",
                "Purpose",
            ),
            list(REGISTRY),
        ),
    }
    names = {DA: "Domain Admins", PAY: "payment-approvers", PRN: "lab-printers", NEST: "it-tier0"}
    meta = {
        "synthetic": True,
        "as_of": AS_OF,
        "watched_group_sids": [PAY],
        "expected_findings": [{"check_id": c, "subject": s} for c, s in EXPECTED],
        "snapshots": [
            {
                "taken_at": t,
                "known_groups": sorted(names),
                "known_members": [f"{DOM}-{a[1]}" for a in ACCOUNTS],
                "memberships": [
                    {"GroupSID": g, "GroupName": names[g], "MemberSID": _sid(r)} for g, r in rows
                ],
            }
            for t, rows in SNAPSHOTS.items()
        ],
        "revocations": [
            {
                "revocation_id": i,
                "member_sid": f"{DOM}-{r}",
                "group_sid": g,
                "decided_at": d,
                "expected": v,
            }
            for i, r, g, d, v in REVOCATIONS
        ],
    }
    files[OUT / "scenario.json"] = json.dumps(meta, indent=2) + "\n"
    return files


def main() -> int:
    files = render()
    if "--check" in sys.argv:
        stale = [
            p for p, txt in files.items() if not p.exists() or p.read_text(encoding="utf-8") != txt
        ]
        for p in stale:
            print(f"STALE {p.relative_to(ROOT)}")
        return 1 if stale else 0
    for p, txt in files.items():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(txt, encoding="utf-8", newline="\n")
    print(f"wrote {len(files)} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
