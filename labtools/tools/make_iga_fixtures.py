"""Generate synthetic identity governance fixtures (corp.lab design). --check compares.

Run: python tools/make_iga_fixtures.py [--check]
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent / "fixtures" / "iga"
HR_COLS = ["EmployeeID", "Name", "Department", "Title", "Status", "ManagerID"]
AD_COLS = ["SamAccountName", "EmployeeID", "Enabled", "DistinguishedName", "Manager", "MemberOf"]

PEOPLE = [
    ("E1000", "Avery Finch", "Finance", "Finance Manager", "Active", ""),
    ("E1001", "Blake Moss", "Finance", "Accounts Payable Clerk", "Active", "E1000"),
    ("E1002", "Casey Lund", "Finance", "Payments Approver", "Active", "E1000"),
    ("E1003", "Dana Ortiz", "Finance", "Financial Analyst", "Active", "E1000"),
    ("E1010", "Emery Hale", "IT", "IT Manager", "Active", ""),
    ("E1011", "Finley Shaw", "IT", "Systems Administrator", "Active", "E1010"),
    ("E1012", "Gray Novak", "IT", "Helpdesk Technician", "Active", "E1010"),
    ("E1020", "Harper Quinn", "HR", "HR Manager", "Active", ""),
    ("E1021", "Indy Park", "HR", "HR Generalist", "Active", "E1020"),
    ("E1030", "Jordan Reyes", "Operations", "Operations Manager", "Active", ""),
    ("E1031", "Kai Brooks", "Operations", "Operations Coordinator", "Active", "E1030"),
    ("E1040", "Lane Ellis", "Finance", "Accounts Payable Clerk", "Terminated", "E1000"),
    ("E1041", "Morgan Pike", "IT", "Systems Administrator", "Terminated", "E1010"),
]
ROLE = {
    "Accounts Payable Clerk": "Payments-Initiate",
    "Payments Approver": "Payments-Approve",
    "Systems Administrator": "Linux-Admins",
}


def dn(sam: str, ou: str) -> str:
    parts = ",".join(f"OU={x}" for x in reversed(ou.split("/")))
    return f"CN={sam},{parts},DC=corp,DC=lab"


def clean_accounts() -> dict[str, dict[str, str]]:
    accts: dict[str, dict[str, str]] = {}
    for eid, _n, dept, title, status, mgr in PEOPLE:
        if status == "Active":
            groups = [f"GG-{dept}"] + ([ROLE[title]] if title in ROLE else [])
            accts[eid] = {
                "SamAccountName": eid,
                "EmployeeID": eid,
                "Enabled": "True",
                "DistinguishedName": dn(eid, f"Corp/Users/{dept}"),
                "Manager": mgr,
                "MemberOf": ";".join(groups),
            }
        else:  # leaver: disabled, moved, managed groups stripped, other groups kept
            accts[eid] = {
                "SamAccountName": eid,
                "EmployeeID": eid,
                "Enabled": "False",
                "DistinguishedName": dn(eid, "Corp/Disabled"),
                "Manager": mgr,
                "MemberOf": "VPN-Users",
            }
    for sam, ou, groups in (
        ("Administrator", "Corp", "Administrators;Domain Admins;Enterprise Admins;Schema Admins"),
        ("adm-e1011", "Corp", "Domain Admins"),
        ("svc-sync", "Corp/Servers", "Account Operators"),
        ("svc-midpoint", "Corp/Servers", ""),
    ):
        accts[sam] = {
            "SamAccountName": sam,
            "EmployeeID": "",
            "Enabled": "True",
            "DistinguishedName": dn(sam, ou),
            "Manager": "",
            "MemberOf": groups,
        }
    accts["E1098"] = {
        "SamAccountName": "E1098",
        "EmployeeID": "E1098",
        "Enabled": "False",
        "DistinguishedName": dn("E1098", "Corp/Users/Operations"),
        "Manager": "",
        "MemberOf": "",
    }  # disabled orphan: must stay silent
    return accts


CONFIG = {"admin_allowlist": ["Administrator", "adm-e1011", "svc-sync"]}


def defect_accounts() -> dict[str, dict[str, str]]:
    a = clean_accounts()
    del a["E1021"]  # LC-01 no account
    a["E1031"]["Enabled"] = "False"  # LC-01 disabled while active
    a["E1003"].update(
        DistinguishedName=dn("E1003", "Corp/Users/IT"), MemberOf="GG-IT"
    )  # LC-02 mover missed
    a["E1040"].update(
        Enabled="True",
        DistinguishedName=dn("E1040", "Corp/Users/Finance"),
        MemberOf="GG-Finance;Payments-Initiate;VPN-Users",
    )  # LC-03 leaver not processed
    a["E1099"] = {
        "SamAccountName": "E1099",
        "EmployeeID": "E1099",
        "Enabled": "True",
        "DistinguishedName": dn("E1099", "Corp/Users/Operations"),
        "Manager": "",
        "MemberOf": "GG-Operations",
    }  # LC-04 orphan, unknown ID
    a["tmp.contractor"] = {
        "SamAccountName": "tmp.contractor",
        "EmployeeID": "",
        "Enabled": "True",
        "DistinguishedName": dn("tmp.contractor", "Corp/Users/IT"),
        "Manager": "",
        "MemberOf": "",
    }  # LC-04 orphan, no ID
    a["E1012"].update(
        Manager="E1000", MemberOf="GG-IT;Linux-Admins"
    )  # LC-05 wrong manager, PA-01 excess
    a["E1011"]["MemberOf"] = "GG-IT"  # PA-01 missing
    a["E1002"]["MemberOf"] = "GG-Finance;Payments-Approve;Payments-Initiate"  # PA-02 excess, PA-03
    a["E1010"]["MemberOf"] = "GG-IT;Domain Admins"  # PA-04 person's account
    a["svc-legacy"] = {
        "SamAccountName": "svc-legacy",
        "EmployeeID": "",
        "Enabled": "True",
        "DistinguishedName": dn("svc-legacy", "Corp/Servers"),
        "Manager": "",
        "MemberOf": "Account Operators",
    }  # PA-04 not allow-listed
    a["E1041"]["MemberOf"] = "Linux-Admins;VPN-Users"  # LC-03 managed group, PA-05
    a["E1030-2"] = {
        "SamAccountName": "E1030-2",
        "EmployeeID": "E1030",
        "Enabled": "True",
        "DistinguishedName": dn("E1030-2", "Corp/Users/Operations"),
        "Manager": "",
        "MemberOf": "GG-Operations",
    }  # LC-01 second account for one person
    a["E1020"]["MemberOf"] = "GG-HR;GG-Finance"  # LC-02 extra department group
    return a


def proof_sets() -> dict[str, dict[str, dict[str, str]]]:
    base = clean_accounts()
    base["E1003"]["MemberOf"] = "GG-Finance;Payments-Approve"  # granted earlier through midPoint
    base["E1031"]["MemberOf"] = "GG-Operations;Payments-Approve"

    def with_groups(changes: dict[str, str]) -> dict[str, dict[str, str]]:
        s = json.loads(json.dumps(base))
        for sam, groups in changes.items():
            s[sam]["MemberOf"] = groups
        return s

    good_after = with_groups({"E1003": "GG-Finance", "E1031": "GG-Operations"})
    bad_after = with_groups(
        {"E1003": "GG-Finance", "E1001": "GG-Finance"}
    )  # E1031 kept, E1001 lost
    return {
        "before": base,
        "good_after": good_after,
        "bad_after": bad_after,
        "bad_repeat2": with_groups({"E1003": "GG-Finance;Payments-Approve", "E1001": "GG-Finance"}),
    }


DECISIONS = [
    ("E1001", "Payments-Initiate", "KEEP"),
    ("E1002", "Payments-Approve", "KEEP"),
    ("E1003", "Payments-Approve", "REVOKE"),
    ("E1031", "Payments-Approve", "REVOKE"),
]


def _csv(cols: list[str], rows: list[dict[str, str]] | list[tuple[str, ...]]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(cols)
    for r in rows:
        w.writerow([r[c] for c in cols] if isinstance(r, dict) else r)
    return buf.getvalue()


def files() -> dict[str, str]:
    hr = _csv(HR_COLS, list(PEOPLE))
    ad = lambda d: _csv(AD_COLS, sorted(d.values(), key=lambda r: r["SamAccountName"]))  # noqa: E731
    cfg = json.dumps(CONFIG, indent=1) + "\n"
    mp_cfg = json.dumps({**CONFIG, "payment_group_owner": "MidPoint"}, indent=1) + "\n"
    ps = proof_sets()
    dec = _csv(["Member", "Group", "Decision"], DECISIONS)
    out = {
        "clean/hr.csv": hr,
        "clean/ad.csv": ad(clean_accounts()),
        "clean/config.json": cfg,
        "defects/hr.csv": hr,
        "defects/ad.csv": ad(defect_accounts()),
        "defects/config.json": cfg,
        "midpoint/hr.csv": hr,
        "midpoint/ad.csv": ad(ps["good_after"]),
        "midpoint/config.json": mp_cfg,
        "proof-good/config.json": mp_cfg,
        "proof-good/decisions.csv": dec,
        "proof-good/ad-before.csv": ad(ps["before"]),
        "proof-good/ad-after.csv": ad(ps["good_after"]),
        "proof-good/ad-repeat1.csv": ad(ps["good_after"]),
        "proof-good/ad-repeat2.csv": ad(ps["good_after"]),
        "proof-bad/config.json": mp_cfg,
        "proof-bad/decisions.csv": dec + "E1012,Payments-Approve,REVOKE\n",
        "proof-bad/ad-before.csv": ad(ps["before"]),
        "proof-bad/ad-after.csv": ad(ps["bad_after"]),
        "proof-bad/ad-repeat1.csv": ad(ps["bad_after"]),
        "proof-bad/ad-repeat2.csv": ad(ps["bad_repeat2"]),
    }
    # ad-proof layout sample (synthetic contents, headers provisional)
    ap = {
        "adproof/conflicts.csv": "Member,GroupA,GroupB\n",
        "adproof/report.md": "# Synthetic ad-proof sample\n",
        "adproof/review.csv": dec,
        "adproof/revocations.csv": "Member,Group\nE1003,Payments-Approve\nE1031,Payments-Approve\n",
        "adproof/scope.json": json.dumps(
            {"synthetic": True, "groups": ["Payments-Initiate", "Payments-Approve"]}
        )
        + "\n",
        "adproof/sign-off.md": "Synthetic sign-off placeholder.\n",
        "adproof/inputs/access.csv": "Member,Group\n",
        "adproof/inputs/ad-after.csv": ad(ps["good_after"]),
        "adproof/inputs/ad-before.csv": ad(ps["before"]),
        "adproof/inputs/ad-repeat1.csv": ad(ps["good_after"]),
        "adproof/inputs/ad-repeat2.csv": ad(ps["good_after"]),
        "adproof/inputs/after.csv": "Member,Group\n",
        "adproof/inputs/campaign.json": json.dumps({"synthetic": True}) + "\n",
        "adproof/inputs/decisions.csv": dec,
        "adproof/inputs/hr.csv": hr,
    }
    lines = [
        f"{hashlib.sha256(v.encode()).hexdigest()}  {k.split('/', 1)[1]}"
        for k, v in sorted(ap.items())
    ]
    ap["adproof/SHA256SUMS"] = "\n".join(lines) + "\n"
    out.update(ap)
    return out


def main() -> int:
    check = "--check" in sys.argv
    stale = []
    for rel, text in files().items():
        p = ROOT / rel
        if check:
            if not p.is_file() or p.read_text(encoding="utf-8") != text:
                stale.append(rel)
        else:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8", newline="\n")
    if check:
        print("stale: " + ", ".join(stale) if stale else "iga fixtures current")
        return 1 if stale else 0
    print(f"wrote {len(files())} files under {ROOT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
