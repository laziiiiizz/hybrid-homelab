"""Generate fixtures/dr deterministically: backup sets, restore records, failure catalog.

Run: python tools/make_dr_fixtures.py [--check]
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "fixtures" / "dr"

BASE_FILES = {
    "directory-export/users.csv": "SamAccountName,Enabled\na.garcia,True\nb.okafor,False\n",
    "directory-export/group_members.csv": "GroupName,Member\npayment-approvers,a.garcia\n",
    "config/audit-baseline.txt": "Security Group Management: Success\n",
    "iac/state-snapshot.json": '{"synthetic": true, "resources": 3}\n',
}


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def backup_set(
    set_id: str,
    created: str,
    files: dict[str, str],
    manifest_override: list[dict[str, Any]] | None = None,
    sums_override: dict[str, str] | None = None,
    extra_on_disk: dict[str, str] | None = None,
    skip_on_disk: tuple[str, ...] = (),
) -> dict[Path, str]:
    base = OUT / "sets" / set_id
    entries = manifest_override or [
        {"path": p, "sha256": _sha(t), "bytes": len(t.encode())} for p, t in sorted(files.items())
    ]
    manifest = {
        "format_version": 1,
        "set_id": set_id,
        "source_role": "domain-controller",
        "created_at": created,
        "synthetic": True,
        "files": entries,
    }
    sums = sums_override if sums_override is not None else {e["path"]: e["sha256"] for e in entries}
    out = {
        base / "manifest.json": json.dumps(manifest, indent=2) + "\n",
        base / "SHA256SUMS": "".join(f"{h}  {p}\n" for p, h in sorted(sums.items())),
    }
    for p, t in {**files, **(extra_on_disk or {})}.items():
        if p not in skip_on_disk:
            out[base / p] = t
    return out


def restore(
    rid: str,
    started: str,
    finished: str,
    checks: list[dict[str, Any]],
    restored: dict[str, str] | None,
    source: str,
) -> dict[Path, str]:
    rec = {
        "restore_id": rid,
        "synthetic": True,
        "source_set": source,
        "started_at": started,
        "finished_at": finished,
        "checks": checks,
    }
    out = {OUT / "restores" / f"{rid}.json": json.dumps(rec, indent=2) + "\n"}
    for p, t in (restored or {}).items():
        out[OUT / "restored" / rid / p] = t
    for f, c in EVIDENCE.items():
        out[OUT / "evidence" / rid / f] = c
    return out


CHECK_NAMES = {
    "domain controller answers LDAP": ("ldap-probe.txt", "LDAP bind ok on dc01.lab.example\n"),
    "membership check payment-approvers": ("m1.txt", "payment-approvers: a.garcia\n"),
    "membership check Domain Admins": ("m2.txt", "Domain Admins: adm.dpatel, bg-admin\n"),
    "audit baseline reapplied": ("auditpol.txt", "Security Group Management: Success\n"),
}
CHECKS_OK = [
    {"name": n, "passed": True, "evidence": {"path": f, "sha256": _sha(c)}}
    for n, (f, c) in CHECK_NAMES.items()
]
EVIDENCE = {f: c for f, c in CHECK_NAMES.values()}
MANDATORY = [c["name"] for c in CHECKS_OK]

TAMPERED = dict(BASE_FILES) | {
    "directory-export/users.csv": "SamAccountName,Enabled\na.garcia,True\nb.okafor,True\n"
}

FAILURES = [
    {
        "id": "DR-01",
        "failure": "Domain controller VM lost or corrupted",
        "detection": "LDAP probe fails; collector heartbeat silence (HL-DET-010)",
        "recovery": "Rebuild from code, restore directory export, reapply audit baseline",
        "acceptance": [
            {"metric": "rto_minutes", "op": "<=", "threshold": 120},
            {"metric": "membership_checks_passed", "op": ">=", "threshold": 4},
        ],
        "evidence": ["restore record", "probe outputs", "timings"],
        "tracked_by": "HL-10",
    },
    {
        "id": "DR-02",
        "failure": "Linux log host lost",
        "detection": "Alertmanager receives no data; heartbeat silence",
        "recovery": "Rebuild host from code; logs since last backup accepted as lost",
        "acceptance": [
            {"metric": "rto_minutes", "op": "<=", "threshold": 60},
            {"metric": "replay_fixture_alerts_match", "op": "==", "threshold": 1},
        ],
        "evidence": ["restore record", "replay output"],
        "tracked_by": "HL-01",
    },
    {
        "id": "DR-03",
        "failure": "Infrastructure state file lost or corrupted",
        "detection": "Plan shows full re-create; state hash mismatch",
        "recovery": "Restore newest verified state snapshot; plan must show no changes",
        "acceptance": [
            {"metric": "plan_changes", "op": "==", "threshold": 0},
            {"metric": "rpo_hours", "op": "<=", "threshold": 24},
        ],
        "evidence": ["verify-set report", "plan output"],
        "tracked_by": "none yet",
    },
    {
        "id": "DR-04",
        "failure": "Backup set silently corrupted",
        "detection": "verify-set reports SHA-256 mismatch",
        "recovery": "Quarantine set; fall back to previous verified generation",
        "acceptance": [{"metric": "corrupt_sets_accepted", "op": "==", "threshold": 0}],
        "evidence": ["verify-set report"],
        "tracked_by": "none yet",
    },
    {
        "id": "DR-05",
        "failure": "Backups stopped running",
        "detection": "Retention check finds a missing day; RPO check fails",
        "recovery": "Fix job; take a new set; verify",
        "acceptance": [{"metric": "days_missing_in_window", "op": "==", "threshold": 0}],
        "evidence": ["retention report"],
        "tracked_by": "none yet",
    },
    {
        "id": "DR-06",
        "failure": "Revoked access restored by a restore or sync",
        "detection": "Revocation verdict RESTORED after restore",
        "recovery": "Re-apply revocation; record the restore as the cause",
        "acceptance": [{"metric": "restored_revocations", "op": "==", "threshold": 0}],
        "evidence": ["revocation report before and after restore"],
        "tracked_by": "identity lab correlator (separate repo)",
    },
]


def render() -> dict[Path, str]:
    files: dict[Path, str] = {}
    files |= backup_set("set-2026-03-01", "2026-03-01T02:00:00Z", BASE_FILES)
    files |= backup_set("set-2026-02-28", "2026-02-28T02:00:00Z", BASE_FILES)
    good_entries: list[dict[str, Any]] = [
        {"path": p, "sha256": _sha(t), "bytes": len(t.encode())}
        for p, t in sorted(BASE_FILES.items())
    ]
    files |= backup_set(
        "set-2026-02-27-tampered", "2026-02-27T02:00:00Z", TAMPERED, manifest_override=good_entries
    )
    files |= backup_set(
        "set-2026-02-26-missing-file",
        "2026-02-26T02:00:00Z",
        BASE_FILES,
        skip_on_disk=("config/audit-baseline.txt",),
    )
    files |= backup_set(
        "set-2026-02-25-unlisted-file",
        "2026-02-25T02:00:00Z",
        BASE_FILES,
        extra_on_disk={"notes/unlisted.txt": "added after hashing\n"},
    )
    files |= backup_set(
        "set-2026-02-24-traversal",
        "2026-02-24T02:00:00Z",
        BASE_FILES,
        manifest_override=[
            *good_entries,
            {"path": "../outside.txt", "sha256": "0" * 64, "bytes": 1},
        ],
        sums_override={e["path"]: e["sha256"] for e in good_entries},
    )
    files |= backup_set(
        "set-2026-02-23-sums-disagree",
        "2026-02-23T02:00:00Z",
        BASE_FILES,
        sums_override={e["path"]: e["sha256"] for e in good_entries[1:]},
    )

    files |= backup_set("set-2026-02-22-empty", "2026-02-22T02:00:00Z", {})
    renamed = backup_set("set-2026-02-21-renamed", "2026-02-21T02:00:00Z", BASE_FILES)
    mpath = OUT / "sets" / "set-2026-02-21-renamed" / "manifest.json"
    renamed[mpath] = renamed[mpath].replace('"set-2026-02-21-renamed"', '"../../../evil"')
    files |= renamed
    files |= restore(
        "rs-01-accepted",
        "2026-03-01T10:00:00Z",
        "2026-03-01T11:30:00Z",
        CHECKS_OK,
        BASE_FILES,
        "set-2026-03-01",
    )
    files |= restore(
        "rs-02-rto-exceeded",
        "2026-03-01T10:00:00Z",
        "2026-03-01T12:00:01Z",
        CHECKS_OK,
        BASE_FILES,
        "set-2026-03-01",
    )
    files |= restore(
        "rs-03-check-failed",
        "2026-03-01T10:00:00Z",
        "2026-03-01T10:40:00Z",
        [*CHECKS_OK[:3], CHECKS_OK[3] | {"passed": False}],
        BASE_FILES,
        "set-2026-03-01",
    )
    files |= restore(
        "rs-04-missing-check",
        "2026-03-01T10:00:00Z",
        "2026-03-01T10:40:00Z",
        CHECKS_OK[:3],
        BASE_FILES,
        "set-2026-03-01",
    )
    files |= restore(
        "rs-05-data-differs",
        "2026-03-01T10:00:00Z",
        "2026-03-01T10:40:00Z",
        CHECKS_OK,
        TAMPERED,
        "set-2026-03-01",
    )
    files |= restore(
        "rs-06-rto-edge",
        "2026-03-01T10:00:00Z",
        "2026-03-01T12:00:00Z",
        CHECKS_OK,
        BASE_FILES,
        "set-2026-03-01",
    )
    files |= restore(
        "rs-07-no-evidence",
        "2026-03-01T10:00:00Z",
        "2026-03-01T10:40:00Z",
        [*CHECKS_OK[:3], CHECKS_OK[3] | {"evidence": {"path": "auditpol.txt", "sha256": "0" * 64}}],
        BASE_FILES,
        "set-2026-03-01",
    )

    scenario = {
        "synthetic": True,
        "as_of": "2026-03-01T12:00:00Z",
        "rpo_hours": 24,
        "retention_days": 3,
        "rto_minutes": 120,
        "mandatory_checks": MANDATORY,
        "required_paths": sorted(BASE_FILES),
        "expected_sets": {
            "set-2026-03-01": [],
            "set-2026-02-28": [],
            "set-2026-02-27-tampered": ["SHA-256 mismatch"],
            "set-2026-02-26-missing-file": ["missing or not a regular file"],
            "set-2026-02-25-unlisted-file": ["present but not listed"],
            "set-2026-02-24-traversal": ["unsafe path"],
            "set-2026-02-23-sums-disagree": ["not in SHA256SUMS"],
            "set-2026-02-22-empty": ["lists no files"],
            "set-2026-02-21-renamed": ["does not match folder"],
        },
        # verified sets cover 03-01 and 02-28 only, so a 3-day window misses 02-27
        "expected_retention_missing": ["2026-02-27"],
        "expected_restores": {
            "rs-01-accepted": [],
            "rs-02-rto-exceeded": ["RTO"],
            "rs-03-check-failed": ["check failed"],
            "rs-04-missing-check": ["mandatory check missing"],
            "rs-05-data-differs": ["differs from backup"],
            "rs-06-rto-edge": [],
            "rs-07-no-evidence": ["evidence hash mismatch"],
        },
    }
    files[OUT / "scenario.json"] = json.dumps(scenario, indent=2) + "\n"
    files[OUT / "failure-scenarios.json"] = (
        json.dumps({"status": "PROPOSED", "synthetic": True, "scenarios": FAILURES}, indent=2)
        + "\n"
    )
    return files


def main() -> int:
    files = render()
    if "--check" in sys.argv:
        stale = [
            p for p, t in files.items() if not p.exists() or p.read_text(encoding="utf-8") != t
        ]
        expected = set(files)
        extra = [p for p in OUT.rglob("*") if p.is_file() and p not in expected]
        for p in [*stale, *extra]:
            print(f"STALE {p.relative_to(ROOT)}")
        return 1 if stale or extra else 0
    for p, t in files.items():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(t, encoding="utf-8", newline="\n")
    print(f"wrote {len(files)} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
