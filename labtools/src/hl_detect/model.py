"""Normalized event record shared by the Windows and Linux parsers."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum


class Action(StrEnum):
    GROUP_MEMBER_ADDED = "group_member_added"
    GROUP_MEMBER_REMOVED = "group_member_removed"
    ACCOUNT_CREATED = "account_created"
    ACCOUNT_ENABLED = "account_enabled"
    ACCOUNT_DISABLED = "account_disabled"
    ACCOUNT_DELETED = "account_deleted"
    PASSWORD_RESET = "password_reset"  # noqa: S105
    LOGON_SUCCESS = "logon_success"
    LOGON_FAILURE = "logon_failure"
    KERBEROS_PREAUTH_FAILURE = "kerberos_preauth_failure"
    CREDENTIAL_VALIDATION = "credential_validation"
    AUDIT_POLICY_CHANGED = "audit_policy_changed"
    AUDIT_LOG_CLEARED = "audit_log_cleared"
    DSRM_PASSWORD_SET = "dsrm_password_set"  # noqa: S105
    PRIV_ESCALATION_FAILURE = "priv_escalation_failure"
    PRIV_ESCALATION_SUCCESS = "priv_escalation_success"
    HEARTBEAT = "heartbeat"


class Source(StrEnum):
    WINDOWS_SECURITY = "windows-security"
    LINUX_AUTH = "linux-auth"


@dataclass(frozen=True)
class Principal:
    name: str
    sid: str | None = None
    domain: str | None = None


@dataclass(frozen=True)
class NormalizedEvent:
    fixture_id: str
    ts: datetime
    source: Source
    host: str
    action: Action
    record_id: int | None = None
    event_id: int | None = None
    actor: Principal | None = None
    target: Principal | None = None
    group: Principal | None = None
    group_scope: str | None = None
    src_ip: str | None = None
    detail: dict[str, str] = field(default_factory=dict)

    def dedupe_key(self) -> tuple[str, str, int | None, int | None, str]:
        # Same host, source and record id means a replayed copy of one event.
        if self.record_id is not None:
            return (self.host, self.source.value, self.record_id, self.event_id, "")
        return (self.host, self.source.value, None, self.event_id, self.fixture_id)
