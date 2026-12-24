"""Generate fixtures/scenarios and fixtures/invalid deterministically. Synthetic data only.

Run: python tools/make_fixtures.py [--check]
"""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
DOM = "S-1-5-21-1111111111-2222222222-3333333333"  # synthetic domain SID
DC, MEMBER, LNX = "dc01.lab.example", "srv01.lab.example", "lnx01.lab.example"
LNX2 = "lnx02.lab.example"
T0 = datetime(2026, 1, 5, 14, 0, 0, tzinfo=UTC)
SEC = "Microsoft-Windows-Security-Auditing"
ADMIN = {
    "SubjectUserSid": f"{DOM}-1104",
    "SubjectUserName": "lab.admin",
    "SubjectDomainName": "LAB",
    "SubjectLogonId": "0x3031e",
}
SYSTEM = {
    "SubjectUserSid": "S-1-5-18",
    "SubjectUserName": "DC$",
    "SubjectDomainName": "LAB",
    "SubjectLogonId": "0x3e7",
}


def ts(seconds: float) -> str:
    return (T0 + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S.%f") + "Z"


def win(
    fid: str,
    eid: int,
    t: float,
    rec: int,
    data: dict[str, str],
    host: str = DC,
    provider: str = SEC,
    payload: str = "EventData",
) -> dict[str, Any]:
    ev: dict[str, Any] = {
        "kind": "windows",
        "synthetic": True,
        "fixture_id": fid,
        "System": {
            "Provider": provider,
            "EventID": eid,
            "Channel": "Security",
            "Computer": host,
            "TimeCreated": ts(t),
            "EventRecordID": rec,
        },
    }
    if payload == "EventData":
        ev["EventData"] = data
    else:
        ev["UserData"] = {"LogFileCleared": data}
    return ev


def member(
    eid: int,
    fid: str,
    t: float,
    rec: int,
    user: str,
    rid: int,
    group: str,
    group_sid: str | None = None,
    host: str = DC,
) -> dict[str, Any]:
    return win(
        fid,
        eid,
        t,
        rec,
        {
            "MemberName": f"CN={user},OU=Staff,DC=lab,DC=example",
            "MemberSid": f"{DOM}-{rid}",
            "TargetUserName": group,
            "TargetDomainName": "LAB" if not group_sid or group_sid.startswith(DOM) else "Builtin",
            "TargetSid": group_sid or f"{DOM}-512",
            **ADMIN,
            "PrivilegeList": "-",
        },
        host,
    )


def user_evt(eid: int, fid: str, t: float, rec: int, user: str, rid: int) -> dict[str, Any]:
    data = {"TargetUserName": user, "TargetDomainName": "LAB", "TargetSid": f"{DOM}-{rid}", **ADMIN}
    if eid == 4720:
        data["SamAccountName"] = user
    return win(fid, eid, t, rec, data)


def fail4625(fid: str, t: float, rec: int, user: str, ip: str = "192.0.2.10") -> dict[str, Any]:
    return win(
        fid,
        4625,
        t,
        rec,
        {
            "SubjectUserSid": "S-1-0-0",
            "SubjectUserName": "-",
            "SubjectDomainName": "-",
            "SubjectLogonId": "0x0",
            "TargetUserSid": "S-1-0-0",
            "TargetUserName": user,
            "TargetDomainName": "LAB",
            "Status": "0xc000006d",
            "FailureReason": "%%2313",
            "SubStatus": "0xc000006a",
            "LogonType": "3",
            "IpAddress": ip,
            "IpPort": "0",
        },
    )


def policy(
    fid: str, t: float, rec: int, subject: dict[str, str], changes: str = "%%8448"
) -> dict[str, Any]:
    return win(
        fid,
        4719,
        t,
        rec,
        {
            **subject,
            "CategoryId": "%%8274",
            "SubcategoryId": "%%12807",
            "SubcategoryGuid": "{0CCE9223-69AE-11D9-BED3-505054503030}",
            "AuditPolicyChanges": changes,
        },
    )


def lnx(fid: str, t: float, line: str, seq: int | None = None, host: str = LNX) -> dict[str, Any]:
    ev: dict[str, Any] = {
        "kind": "linux",
        "synthetic": True,
        "fixture_id": fid,
        "host": host,
        "ts": ts(t),
        "line": line,
    }
    if seq is not None:
        ev["seq"] = seq
    return ev


def hb(fid: str, t: float, host: str = LNX, source: str = "linux-auth") -> dict[str, Any]:
    return {
        "kind": "heartbeat",
        "synthetic": True,
        "fixture_id": fid,
        "host": host,
        "source": source,
        "ts": ts(t),
    }


def sudo_ok(fid: str, t: float, user: str) -> dict[str, Any]:
    return lnx(
        fid,
        t,
        f"sudo: {user} : TTY=pts/0 ; PWD=/home/{user} ; USER=root ; "
        "COMMAND=/usr/bin/systemctl status alloy",
    )


def sc(
    sid: str,
    title: str,
    events: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
    absent: list[str],
    config: dict[str, Any] | None = None,
    until: float | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {"scenario_id": sid, "title": title, "synthetic": True}
    if config:
        out["config"] = config
    if until is not None:
        out["evaluate_until"] = ts(until)
    out["events"] = events
    out["expect"] = {"alerts": alerts, "absent_rules": absent}
    return out


WATCHED = {"watched_group_sids": [f"{DOM}-1201"]}

SCENARIOS = [
    sc(
        "S01-priv-add-domain-admins",
        "4728: member added to Domain Admins",
        [member(4728, "s01-e1", 0, 1001, "j.doe", 1501, "Domain Admins")],
        [{"rule_id": "HL-DET-001", "severity": "high", "evidence": ["s01-e1"]}],
        ["HL-DET-002", "HL-DET-003", "HL-DET-007"],
    ),
    sc(
        "S02-benign-group-add",
        "4728: member added to an unwatched, unprivileged group",
        [
            member(4728, "s02-e1", 0, 1001, "j.doe", 1501, "lab-printers", f"{DOM}-1105"),
            policy("s02-e0", -10, 1000, SYSTEM, "%%8449"),
        ],
        [{"rule_id": "HL-DET-004", "severity": "low", "evidence": ["s02-e0"]}],
        ["HL-DET-001", "HL-DET-003"],
    ),
    sc(
        "S03-watched-group-change",
        "4756/4757: payment-approver group add and remove",
        [
            member(4756, "s03-e1", 0, 1001, "a.lee", 1502, "payment-approvers", f"{DOM}-1201"),
            member(4757, "s03-e2", 600, 1002, "a.lee", 1502, "payment-approvers", f"{DOM}-1201"),
        ],
        [{"rule_id": "HL-DET-003", "count": 2, "evidence": ["s03-e1"]}],
        ["HL-DET-001", "HL-DET-002"],
        WATCHED,
    ),
    sc(
        "S04-priv-remove",
        "4729: member removed from Domain Admins",
        [member(4729, "s04-e1", 0, 1001, "j.doe", 1501, "Domain Admins")],
        [{"rule_id": "HL-DET-002", "severity": "low", "evidence": ["s04-e1"]}],
        ["HL-DET-001"],
    ),
    sc(
        "S05-builtin-admins-local",
        "4732: member added to Builtin Administrators on a member server",
        [
            member(
                4732,
                "s05-e1",
                0,
                5001,
                "svc.backup",
                1601,
                "Administrators",
                "S-1-5-32-544",
                MEMBER,
            ),
            member(
                4733,
                "s05-e2",
                900,
                5002,
                "svc.backup",
                1601,
                "Administrators",
                "S-1-5-32-544",
                MEMBER,
            ),
        ],
        [
            {"rule_id": "HL-DET-001", "evidence": ["s05-e1"]},
            {"rule_id": "HL-DET-002", "evidence": ["s05-e2"]},
        ],
        ["HL-DET-003"],
    ),
    sc(
        "S06-audit-policy-change",
        "4719: admin removal (high), SYSTEM addition (low), SYSTEM removal (high)",
        [
            policy("s06-e1", 0, 1001, ADMIN),
            policy("s06-e2", 60, 1002, SYSTEM, "%%8449"),
            policy("s06-e3", 120, 1003, SYSTEM, "%%8448, %%8450"),
        ],
        [
            {"rule_id": "HL-DET-004", "severity": "high", "evidence": ["s06-e1"]},
            {"rule_id": "HL-DET-004", "severity": "low", "evidence": ["s06-e2"]},
            {"rule_id": "HL-DET-004", "severity": "high", "evidence": ["s06-e3"]},
        ],
        ["HL-DET-005"],
    ),
    sc(
        "S07-log-cleared",
        "1102: Security log cleared",
        [
            win(
                "s07-e1",
                1102,
                0,
                1001,
                ADMIN,
                provider="Microsoft-Windows-Eventlog",
                payload="UserData",
            )
        ],
        [{"rule_id": "HL-DET-005", "severity": "critical", "evidence": ["s07-e1"]}],
        ["HL-DET-004", "HL-DET-006"],
    ),
    sc(
        "S08-dsrm",
        "4794: DSRM administrator password set attempt",
        [win("s08-e1", 4794, 0, 1001, {**ADMIN, "Workstation": "DC", "Status": "0x0"})],
        [{"rule_id": "HL-DET-006", "evidence": ["s08-e1"]}],
        ["HL-DET-005"],
    ),
    sc(
        "S09-new-account-priv-edge",
        "4720 then Domain Admins add exactly 3600 s later (inclusive)",
        [
            user_evt(4720, "s09-e1", 0, 1001, "new.hire", 1701),
            member(4728, "s09-e2", 3600, 1002, "new.hire", 1701, "Domain Admins"),
        ],
        [
            {"rule_id": "HL-DET-007", "severity": "critical", "evidence": ["s09-e1", "s09-e2"]},
            {"rule_id": "HL-DET-001", "evidence": ["s09-e2"]},
        ],
        [],
    ),
    sc(
        "S10-new-account-priv-late",
        "4720 then Domain Admins add 3601 s later (outside window)",
        [
            user_evt(4720, "s10-e1", 0, 1001, "new.hire", 1701),
            member(4728, "s10-e2", 3601, 1002, "new.hire", 1701, "Domain Admins"),
        ],
        [{"rule_id": "HL-DET-001", "evidence": ["s10-e2"]}],
        ["HL-DET-007"],
    ),
    sc(
        "S11-password-guessing-edge",
        "5 x 4625 for one account spanning exactly 300 s",
        [fail4625(f"s11-e{i}", i * 75, 1001 + i, "j.doe") for i in range(5)],
        [{"rule_id": "HL-DET-008", "evidence": [f"s11-e{i}" for i in range(5)]}],
        [],
    ),
    sc(
        "S12-password-guessing-near-miss",
        "5 x 4625 spread past 300 s, plus 4 for another user",
        [fail4625(f"s12-e{i}", t, 1001 + i, "j.doe") for i, t in enumerate([0, 100, 200, 301, 400])]
        + [fail4625(f"s12-f{i}", 10 + i, 1006 + i, "a.lee") for i in range(4)],
        [],
        ["HL-DET-008"],
    ),
    sc(
        "S13-linux-priv-group",
        "usermod/gpasswd adds to sudo and wheel; gpasswd removal",
        [
            lnx("s13-e1", 0, "usermod[2101]: add 'alice' to group 'sudo'"),
            lnx("s13-e2", 60, "gpasswd[2102]: user bob added by root to group wheel"),
            lnx("s13-e3", 120, "gpasswd[2103]: user bob removed by root from group wheel"),
            lnx("s13-e4", 180, "usermod[2104]: add 'carol' to group 'video'"),
        ],
        [
            {"rule_id": "HL-DET-001", "count": 2, "evidence": ["s13-e1"]},
            {"rule_id": "HL-DET-002", "evidence": ["s13-e3"]},
        ],
        ["HL-DET-003"],
    ),
    sc(
        "S14-sudo-denied",
        "sudo: 3 incorrect password attempts; user NOT in sudoers",
        [
            lnx(
                "s14-e1",
                0,
                "sudo: alice : 3 incorrect password attempts ; TTY=pts/1 ; "
                "PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id",
            ),
            lnx(
                "s14-e2",
                30,
                "sudo: mallory : user NOT in sudoers ; TTY=pts/2 ; "
                "PWD=/home/mallory ; USER=root ; COMMAND=/bin/bash",
            ),
        ],
        [{"rule_id": "HL-DET-009", "count": 2, "evidence": ["s14-e2"]}],
        ["HL-DET-001"],
    ),
    sc(
        "S15-linux-new-account-priv",
        "useradd then usermod sudo within window",
        [
            lnx(
                "s15-e1",
                0,
                "useradd[2201]: new user: name=dave, UID=1005, GID=1005, "
                "home=/home/dave, shell=/bin/bash, from=/dev/pts/0",
            ),
            lnx("s15-e2", 120, "usermod[2202]: add 'dave' to group 'sudo'"),
        ],
        [
            {"rule_id": "HL-DET-007", "evidence": ["s15-e1", "s15-e2"]},
            {"rule_id": "HL-DET-001", "evidence": ["s15-e2"]},
        ],
        [],
    ),
    sc(
        "S16-ssh-guessing",
        "5 sshd failures for an invalid user from one address; one success",
        [
            lnx(
                f"s16-e{i}",
                i * 20,
                f"sshd[{3000 + i}]: Failed password for invalid user oracle "
                f"from 203.0.113.7 port {40000 + i} ssh2",
            )
            for i in range(5)
        ]
        + [
            lnx(
                "s16-ok",
                200,
                "sshd-session[3010]: Accepted publickey for alice from 198.51.100.4 port 50122 "
                "ssh2: ED25519 SHA256:c3ludGhldGljLWZpeHR1cmUta2V5LTAwMDE",
            )
        ],
        [{"rule_id": "HL-DET-008", "evidence": ["s16-e0", "s16-e4"]}],
        ["HL-DET-009"],
    ),
    sc(
        "S17-record-gap",
        "EventRecordID 2001, 2002, 2005: two records lost",
        [
            user_evt(4722, "s17-e1", 0, 2001, "j.doe", 1501),
            user_evt(4722, "s17-e2", 10, 2002, "a.lee", 1502),
            user_evt(4722, "s17-e3", 20, 2005, "b.kim", 1503),
        ],
        [{"rule_id": "HL-DET-010", "evidence": ["s17-e2", "s17-e3"]}],
        [],
        {"record_gap_streams": [f"{DC}|windows-security"]},
    ),
    sc(
        "S18-duplicate-replay",
        "same 4728 delivered twice (same record id) gives one alert",
        [
            member(4728, "s18-e1", 0, 1001, "j.doe", 1501, "Domain Admins"),
            member(4728, "s18-e1-replay", 0, 1001, "j.doe", 1501, "Domain Admins"),
        ],
        [{"rule_id": "HL-DET-001", "count": 1}],
        ["HL-DET-010", "HL-DET-011"],
    ),
    sc(
        "S19-silence-edge",
        "heartbeats every 60 s, then exactly 300 s of silence",
        [hb(f"s19-h{i}", i * 60) for i in range(4)] + [hb("s19-h4", 180 + 300)],
        [{"rule_id": "HL-DET-010", "evidence": ["s19-h3", "s19-h4"]}],
        [],
        until=480,
    ),
    sc(
        "S20-silence-near-miss",
        "heartbeats with a 299 s gap; evaluated 299 s after the last",
        [hb("s20-h0", 0), hb("s20-h1", 299)],
        [],
        ["HL-DET-010"],
        until=598,
    ),
    sc(
        "S21-quiet-stream-no-heartbeat",
        "auth events 2 h apart, no heartbeats: not collection loss",
        [sudo_ok("s21-e1", 0, "alice"), sudo_ok("s21-e2", 7200, "alice")],
        [],
        ["HL-DET-010", "HL-DET-009"],
        until=14400,
    ),
    sc(
        "S22-sudo-accepted",
        "sudo accepted commands raise nothing",
        [sudo_ok("s22-e1", 0, "alice"), sudo_ok("s22-e2", 5, "bob")],
        [],
        ["HL-DET-009", "HL-DET-001"],
    ),
    sc(
        "S23-single-record-gap",
        "EventRecordID 3001 then 3003: one record lost",
        [
            user_evt(4725, "s23-e1", 0, 3001, "j.doe", 1501),
            user_evt(4725, "s23-e2", 30, 3003, "a.lee", 1502),
        ],
        [{"rule_id": "HL-DET-010", "evidence": ["s23-e1", "s23-e2"]}],
        [],
        {"record_gap_streams": [f"{DC}|windows-security"]},
    ),
    sc(
        "S24-sustained-guessing",
        "10 x 4625 for one account inside 300 s gives two burst alerts, not six",
        [fail4625(f"s24-e{i}", i * 25, 4001 + i, "j.doe") for i in range(10)],
        [{"rule_id": "HL-DET-008", "count": 2, "evidence": ["s24-e0", "s24-e4"]}],
        [],
    ),
    sc(
        "S25-privileged-and-watched",
        "Domain Admins is also watched: privileged rule only, no duplicate correlator hand-off",
        [member(4728, "s25-e1", 0, 1001, "j.doe", 1501, "Domain Admins")],
        [{"rule_id": "HL-DET-001", "evidence": ["s25-e1"]}],
        ["HL-DET-003"],
        {"watched_group_sids": [f"{DOM}-512"]},
    ),
    sc(
        "S26-two-hosts-same-seq",
        "two Linux hosts with the same seq: both sudo adds alert",
        [
            lnx("s26-e1", 0, "usermod[2301]: add 'alice' to group 'sudo'", seq=10),
            lnx("s26-e2", 0, "usermod[2301]: add 'mallory' to group 'sudo'", seq=10, host=LNX2),
        ],
        [{"rule_id": "HL-DET-001", "count": 2, "evidence": ["s26-e2"]}],
        ["HL-DET-011", "HL-DET-010"],
    ),
    sc(
        "S27-record-reset",
        "records 5000-5001 then 10-11 (log recreated): a reset, not a gap",
        [
            user_evt(4725, "s27-e1", 0, 5000, "j.doe", 1501),
            user_evt(4725, "s27-e2", 10, 5001, "a.lee", 1502),
            user_evt(4725, "s27-e3", 600, 10, "b.kim", 1503),
            user_evt(4725, "s27-e4", 610, 11, "c.ng", 1504),
        ],
        [],
        ["HL-DET-010"],
        {"record_gap_streams": [f"{DC}|windows-security"]},
    ),
    sc(
        "S28-conflicting-duplicate",
        "same record id twice with a different member: integrity alert, first copy kept",
        [
            member(4728, "s28-e1", 0, 1001, "j.doe", 1501, "Domain Admins"),
            member(4728, "s28-e2", 0, 1001, "decoy.user", 1999, "Domain Admins"),
        ],
        [
            {"rule_id": "HL-DET-011", "severity": "high", "evidence": ["s28-e1", "s28-e2"]},
            {"rule_id": "HL-DET-001", "evidence": ["s28-e1"]},
        ],
        [],
    ),
    sc(
        "S29-shadow-group-twin",
        "usermod writes group and gshadow lines for one change: one alert",
        [
            lnx("s29-e1", 0, "usermod[2401]: add 'erin' to group 'docker'"),
            lnx("s29-e2", 0, "usermod[2401]: add 'erin' to shadow group 'docker'"),
        ],
        [{"rule_id": "HL-DET-001", "count": 1, "evidence": ["s29-e1"]}],
        [],
    ),
    sc(
        "S30-guessing-split-hosts",
        "3 failures on each of two hosts for one account: no single-host burst",
        [fail4625(f"s30-a{i}", i * 10, 6001 + i, "j.doe") for i in range(3)]
        + [
            lnx(
                f"s30-b{i}",
                i * 10,
                f"sshd[{3100 + i}]: Failed password for j.doe "
                f"from 203.0.113.9 port {41000 + i} ssh2",
            )
            for i in range(3)
        ],
        [],
        ["HL-DET-008"],
    ),
    sc(
        "S31-account-operators",
        "4732: member added to Builtin Account Operators",
        [member(4732, "s31-e1", 0, 1001, "h.ito", 1801, "Account Operators", "S-1-5-32-548")],
        [{"rule_id": "HL-DET-001", "evidence": ["s31-e1"]}],
        [],
    ),
    sc(
        "S32-sudo-pwd-with-space",
        "sudo denied from a working directory that contains a space",
        [
            lnx(
                "s32-e1",
                0,
                "sudo: alice : 3 incorrect password attempts ; TTY=pts/1 ; "
                "PWD=/home/alice/My Docs ; USER=root ; COMMAND=/usr/bin/id",
            ),
        ],
        [{"rule_id": "HL-DET-009", "evidence": ["s32-e1"]}],
        [],
    ),
    sc(
        "S33-silence-until-edge",
        "one heartbeat, evaluated exactly 300 s later",
        [hb("s33-h0", 0)],
        [{"rule_id": "HL-DET-010", "evidence": ["s33-h0"]}],
        [],
        until=300,
    ),
]

GOOD_EVENT = member(4728, "inv-e1", 0, 1001, "j.doe", 1501, "Domain Admins")


def bad(
    name: str, error: str, events: list[Any] | None = None, **extra: Any
) -> tuple[str, dict[str, Any]]:
    body: dict[str, Any] = {
        "scenario_id": name,
        "_expect_error": error,
        "events": events if events is not None else [GOOD_EVENT],
        "expect": {"alerts": [], "absent_rules": []},
    }
    body.update(extra)
    return name, body


def _copy(ev: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = json.loads(json.dumps(ev))
    return out


def _without(ev: dict[str, Any], field: str) -> dict[str, Any]:
    e = _copy(ev)
    del e["EventData"][field]
    return e


def _sys(ev: dict[str, Any], **kv: Any) -> dict[str, Any]:
    e = _copy(ev)
    e["System"].update(kv)
    return e


INVALID = [
    bad("X01-missing-membersid", "missing fields", [_without(GOOD_EVENT, "MemberSid")]),
    bad(
        "X02-wrong-provider", "provider", [_sys(GOOD_EVENT, Provider="Microsoft-Windows-Eventlog")]
    ),
    bad("X03-not-synthetic", "synthetic must be true", [GOOD_EVENT | {"synthetic": False}]),
    bad("X04-unknown-eventid", "unsupported EventID", [_sys(GOOD_EVENT, EventID=4999)]),
    bad("X05-local-time", "UTC", [_sys(GOOD_EVENT, TimeCreated="2026-01-05T14:00:00")]),
    bad(
        "X06-unparsed-linux-line",
        "matches no known pattern",
        [lnx("x06", 0, "kernel: something unrelated")],
    ),
    bad(
        "X07-unknown-evidence",
        "is not a fixture",
        expect={"alerts": [{"rule_id": "HL-DET-001", "evidence": ["nope"]}], "absent_rules": []},
    ),
    bad("X08-unknown-config", "unknown config keys", config={"threshold": 3}),
    bad(
        "X09-absent-and-expected",
        "absent_rules",
        expect={"alerts": [{"rule_id": "HL-DET-001"}], "absent_rules": ["HL-DET-001"]},
    ),
    bad("X10-record-zero", "EventRecordID", [_sys(GOOD_EVENT, EventRecordID=0)]),
    bad("X11-wrong-channel", "channel", [_sys(GOOD_EVENT, Channel="System")]),
    bad("X12-oversize-line", "2048", [lnx("x12", 0, "sudo: " + "a" * 2100)]),
    bad("X13-empty-events", "non-empty", []),
    bad(
        "X14-unknown-rule",
        "unknown rule_id",
        expect={"alerts": [{"rule_id": "HL-DET-999"}], "absent_rules": []},
    ),
]


def render() -> dict[Path, str]:
    out = {}
    for s in SCENARIOS:
        out[ROOT / "fixtures" / "scenarios" / f"{s['scenario_id']}.json"] = (
            json.dumps(s, indent=2) + "\n"
        )
    for name, body in INVALID:
        out[ROOT / "fixtures" / "invalid" / f"{name}.json"] = json.dumps(body, indent=2) + "\n"
    return out


def main() -> int:
    files = render()
    if "--check" in sys.argv:
        stale = [
            p
            for p, text in files.items()
            if not p.exists() or p.read_text(encoding="utf-8") != text
        ]
        for p in stale:
            print(f"STALE {p.relative_to(ROOT)}")
        return 1 if stale else 0
    for p, text in files.items():
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8", newline="\n")
    print(f"wrote {len(files)} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
