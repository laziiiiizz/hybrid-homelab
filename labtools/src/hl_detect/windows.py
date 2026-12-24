"""Parse Windows Security event fixtures (System + EventData/UserData) into NormalizedEvent."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from .errors import FixtureError
from .model import Action, NormalizedEvent, Principal, Source
from .specs import SPECS


def parse_ts(value: Any, where: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise FixtureError(f"{where}: timestamp must be an ISO-8601 UTC string ending in Z")
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise FixtureError(f"{where}: bad timestamp {value!r}") from exc


def _payload(raw: dict[str, Any], path: str, where: str) -> dict[str, str]:
    node: Any = raw
    for part in path.split("."):
        if not isinstance(node, dict) or part not in node:
            raise FixtureError(f"{where}: missing {path}")
        node = node[part]
    if not isinstance(node, dict) or not all(isinstance(v, str) for v in node.values()):
        raise FixtureError(f"{where}: {path} must map field names to strings")
    return dict(node)


def parse_windows(raw: dict[str, Any]) -> NormalizedEvent:
    fid = str(raw.get("fixture_id", "?"))
    system = raw.get("System")
    if not isinstance(system, dict):
        raise FixtureError(f"{fid}: missing System")
    event_id = system.get("EventID")
    if not isinstance(event_id, int) or event_id not in SPECS:
        raise FixtureError(f"{fid}: unsupported EventID {event_id!r}")
    spec = SPECS[event_id]
    if system.get("Provider") != spec.provider:
        raise FixtureError(f"{fid}: provider for {event_id} must be {spec.provider}")
    if system.get("Channel") != "Security":
        raise FixtureError(f"{fid}: channel must be Security")
    record_id = system.get("EventRecordID")
    if not isinstance(record_id, int) or isinstance(record_id, bool) or record_id < 1:
        raise FixtureError(f"{fid}: EventRecordID must be a positive integer")
    host = system.get("Computer")
    if not isinstance(host, str) or not host:
        raise FixtureError(f"{fid}: Computer (unique host name) required")
    data = _payload(raw, spec.payload, fid)
    missing = [k for k in spec.required if k not in data]
    if missing:
        raise FixtureError(f"{fid}: {event_id} missing fields {missing}")

    actor = (
        Principal(data["SubjectUserName"], data["SubjectUserSid"], data.get("SubjectDomainName"))
        if "SubjectUserSid" in data
        else None
    )
    target = None
    group = None
    if spec.action in (Action.GROUP_MEMBER_ADDED, Action.GROUP_MEMBER_REMOVED):
        target = Principal(data["MemberName"], data["MemberSid"])
        group = Principal(data["TargetUserName"], data["TargetSid"], data["TargetDomainName"])
    elif "TargetSid" in data:
        target = Principal(data["TargetUserName"], data["TargetSid"], data.get("TargetDomainName"))
    elif "TargetUserName" in data:
        target = Principal(
            data["TargetUserName"], data.get("TargetUserSid"), data.get("TargetDomainName")
        )

    detail: dict[str, str] = {
        k: data[k]
        for k in ("LogonType", "Status", "SubStatus", "SubcategoryGuid", "AuditPolicyChanges")
        if k in data
    }
    src_ip = data.get("IpAddress")
    return NormalizedEvent(
        fixture_id=fid,
        ts=parse_ts(system.get("TimeCreated"), fid),
        source=Source.WINDOWS_SECURITY,
        host=host,
        action=spec.action,
        record_id=record_id,
        event_id=event_id,
        actor=actor,
        target=target,
        group=group,
        group_scope=spec.group_scope,
        src_ip=src_ip if src_ip not in (None, "-") else None,
        detail=detail,
    )
