from datetime import UTC, datetime, timedelta
from typing import Any

import pytest

from hl_detect.config import DetectionConfig
from hl_detect.engine import evaluate, parse_event

T0 = datetime(2026, 1, 5, 14, 0, tzinfo=UTC)
_record = iter(range(1, 10_000))


def _win(eid: int, data: dict[str, str], seconds: int) -> dict[str, Any]:
    return {
        "kind": "windows",
        "synthetic": True,
        "fixture_id": f"e{eid}-{seconds}",
        "System": {
            "Provider": "Microsoft-Windows-Security-Auditing",
            "EventID": eid,
            "Channel": "Security",
            "Computer": "dc01.lab.example",
            "TimeCreated": (T0 + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
            "EventRecordID": next(_record),
        },
        "EventData": data,
    }


def kerberos(status: str, seconds: int, user: str = "j.doe") -> dict[str, Any]:
    return _win(
        4771,
        {
            "TargetUserName": user,
            "TargetSid": "S-1-5-21-1-2-3-1105",
            "ServiceName": "krbtgt/LAB",
            "TicketOptions": "0x40810010",
            "Status": status,
            "PreAuthType": "2",
            "IpAddress": "::ffff:192.0.2.10",
            "IpPort": "50123",
        },
        seconds,
    )


def ntlm(status: str, seconds: int, user: str = "j.doe") -> dict[str, Any]:
    return _win(
        4776,
        {
            "PackageName": "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0",
            "TargetUserName": user,
            "Workstation": "WS01",
            "Status": status,
        },
        seconds,
    )


def interactive(seconds: int, user: str = "j.doe") -> dict[str, Any]:
    return _win(
        4625,
        {
            "SubjectUserSid": "S-1-0-0",
            "SubjectUserName": "-",
            "SubjectDomainName": "-",
            "TargetUserSid": "S-1-0-0",
            "TargetUserName": user,
            "TargetDomainName": "LAB",
            "Status": "0xc000006d",
            "SubStatus": "0xc000006a",
            "LogonType": "3",
            "IpAddress": "192.0.2.10",
        },
        seconds,
    )


def guessing_alerts(raws: list[dict[str, Any]]) -> list[Any]:
    alerts = evaluate([parse_event(r) for r in raws], DetectionConfig())
    return [a for a in alerts if a.rule_id == "HL-DET-008"]


def test_kerberos_pre_auth_failure_keeps_the_client_address() -> None:
    e = parse_event(kerberos("0x18", 0))
    assert e.target is not None and e.target.name == "j.doe"
    assert e.src_ip == "::ffff:192.0.2.10"
    assert e.detail["Status"] == "0x18"


@pytest.mark.parametrize(
    ("make", "status"),
    [(kerberos, "0x18"), (ntlm, "0xC000006A"), (ntlm, "0xc0000064")],
)
def test_five_wrong_passwords_at_the_dc_raise_one_alert(make: Any, status: str) -> None:
    alerts = guessing_alerts([make(status, s) for s in (0, 60, 120, 180, 240)])
    assert len(alerts) == 1
    assert alerts[0].key == "j.doe"


def test_four_wrong_passwords_stay_below_the_threshold() -> None:
    assert guessing_alerts([kerberos("0x18", s) for s in (0, 60, 120, 180)]) == []


def test_failures_spread_beyond_the_window_raise_nothing() -> None:
    assert guessing_alerts([kerberos("0x18", s) for s in (0, 100, 200, 300, 301)]) == []


@pytest.mark.parametrize(
    ("make", "status"),
    [(ntlm, "0x0"), (kerberos, "0x12"), (kerberos, "0x17"), (ntlm, "0xc0000234")],
)
def test_successes_and_lockout_or_expiry_codes_are_not_guessing(make: Any, status: str) -> None:
    assert guessing_alerts([make(status, s) for s in (0, 30, 60, 90, 120, 150)]) == []


def test_one_attempt_logged_twice_by_the_dc_is_not_counted_twice() -> None:
    # A bad interactive logon at the DC writes both 4625 and 4776 for the same attempt
    raws = [interactive(s) for s in (0, 60, 120)] + [ntlm("0xc000006a", s) for s in (0, 60, 120)]
    assert guessing_alerts(raws) == []
