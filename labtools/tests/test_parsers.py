from typing import Any

import pytest

from hl_detect.engine import parse_event
from hl_detect.errors import FixtureError
from hl_detect.linux import PATTERNS, parse_linux
from hl_detect.model import Action, Source
from hl_detect.privileged import is_privileged_linux_group, is_privileged_windows_sid
from hl_detect.specs import SPECS

DOM = "S-1-5-21-1111111111-2222222222-3333333333"


@pytest.mark.parametrize(
    ("sid", "expected"),
    [
        (f"{DOM}-512", True),
        (f"{DOM}-519", True),
        (f"{DOM}-518", True),
        (f"{DOM}-520", True),
        (f"{DOM}-513", False),
        (f"{DOM}-5120", False),
        ("S-1-5-32-544", True),
        ("S-1-5-32-545", False),
        (None, False),
        ("", False),
        ("S-1-5-18", False),
    ],
)
def test_privileged_windows_sid(sid: str | None, expected: bool) -> None:
    assert is_privileged_windows_sid(sid) is expected


def test_extra_privileged_sid() -> None:
    assert is_privileged_windows_sid(f"{DOM}-1300", frozenset({f"{DOM}-1300"}))


def test_linux_privileged_groups() -> None:
    assert is_privileged_linux_group("sudo") and is_privileged_linux_group("wheel")
    assert is_privileged_linux_group("docker") and is_privileged_linux_group("lxd")
    assert not is_privileged_linux_group("video") and not is_privileged_linux_group(None)


def _win(eid: int, data: dict[str, str], **sys_over: Any) -> dict[str, Any]:
    system = {
        "Provider": SPECS[eid].provider,
        "EventID": eid,
        "Channel": "Security",
        "Computer": "domain-controller",
        "TimeCreated": "2026-01-05T14:00:00.000000Z",
        "EventRecordID": 7,
    }
    system.update(sys_over)
    return {
        "kind": "windows",
        "synthetic": True,
        "fixture_id": "t",
        "System": system,
        "EventData": data,
    }


def test_group_event_maps_member_and_group() -> None:
    data = {k: "x" for k in SPECS[4728].required}
    data.update(
        MemberSid=f"{DOM}-1501",
        MemberName="CN=j",
        TargetSid=f"{DOM}-512",
        TargetUserName="Domain Admins",
    )
    e = parse_event(_win(4728, data))
    assert e.action is Action.GROUP_MEMBER_ADDED
    assert e.target is not None and e.target.sid == f"{DOM}-1501"
    assert e.group is not None and e.group.sid == f"{DOM}-512"
    assert e.group_scope == "global" and e.source is Source.WINDOWS_SECURITY
    assert e.ts.utcoffset() is not None


def test_bool_record_id_rejected() -> None:
    data = {k: "x" for k in SPECS[4728].required}
    with pytest.raises(FixtureError, match="EventRecordID"):
        parse_event(_win(4728, data, EventRecordID=True))


def test_dash_ip_becomes_none() -> None:
    data = {k: "x" for k in SPECS[4625].required} | {"IpAddress": "-"}
    assert parse_event(_win(4625, data)).src_ip is None


def test_every_spec_has_a_learn_microsoft_source() -> None:
    for spec in SPECS.values():
        assert spec.source_url.startswith("https://learn.microsoft.com/")
        assert spec.grounding in {"verified", "inferred"}


def test_every_linux_pattern_is_exercised_by_a_line() -> None:
    lines = {
        "sshd_accepted": "sshd[1]: Accepted publickey for a from 198.51.100.1 port 2 ssh2",
        "sshd_failed": "sshd[1]: Failed password for a from 198.51.100.1 port 2 ssh2",
        "sudo_denied": "sudo: a : command not allowed ; TTY=pts/0 ; PWD=/ ; USER=root ; "
        "COMMAND=/bin/sh",
        "sudo_accepted": "sudo: a : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls",
        "usermod_add": "usermod[1]: add 'a' to group 'sudo'",
        "usermod_del": "usermod[1]: delete 'a' from group 'sudo'",
        "gpasswd_add": "gpasswd[1]: user a added by root to group sudo",
        "gpasswd_del": "gpasswd[1]: user a removed by root from group sudo",
        "useradd": "useradd[1]: new user: name=a, UID=1, GID=1, home=/home/a, shell=/bin/sh",
    }
    assert set(lines) == {p.name for p in PATTERNS}
    for name, line in lines.items():
        e = parse_linux(
            {
                "fixture_id": name,
                "host": "linux-host",
                "ts": "2026-01-05T14:00:00Z",
                "line": line,
            }
        )
        assert e.detail["pattern"] == name


def test_sudo_denied_not_misread_as_accepted() -> None:
    e = parse_linux(
        {
            "fixture_id": "d",
            "host": "h",
            "ts": "2026-01-05T14:00:00Z",
            "line": "sudo: a : user NOT in sudoers ; TTY=pts/0 ; PWD=/ ; USER=root ; "
            "COMMAND=/bin/sh",
        }
    )
    assert e.action is Action.PRIV_ESCALATION_FAILURE
