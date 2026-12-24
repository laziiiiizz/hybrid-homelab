"""Required fields per Windows event ID, with the Microsoft page each set was checked against."""

from __future__ import annotations

from dataclasses import dataclass

from .model import Action

MS = "https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/"
MS_PREV = (
    "https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/"
    "security/threat-protection/auditing/"
)
APPX_L = (
    "https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/"
    "appendix-l--events-to-monitor"
)
SECURITY_AUDITING = "Microsoft-Windows-Security-Auditing"
EVENTLOG = "Microsoft-Windows-Eventlog"

_SUBJECT = ("SubjectUserSid", "SubjectUserName", "SubjectDomainName", "SubjectLogonId")
_GROUP_MEMBER = (
    "MemberName",
    "MemberSid",
    "TargetUserName",
    "TargetDomainName",
    "TargetSid",
    *_SUBJECT,
    "PrivilegeList",
)
_USER_TARGET = ("TargetUserName", "TargetDomainName", "TargetSid", *_SUBJECT)


@dataclass(frozen=True)
class EventSpec:
    event_id: int
    title: str
    provider: str
    action: Action
    required: tuple[str, ...]
    source_url: str
    # verified = fields read on the cited page; inferred = same subcategory schema, not read
    grounding: str
    group_scope: str | None = None
    payload: str = "EventData"


SPECS: dict[int, EventSpec] = {
    s.event_id: s
    for s in (
        EventSpec(
            4728,
            "A member was added to a security-enabled global group.",
            SECURITY_AUDITING,
            Action.GROUP_MEMBER_ADDED,
            _GROUP_MEMBER,
            MS + "audit-security-group-management",
            "inferred",
            "global",
        ),
        EventSpec(
            4729,
            "A member was removed from a security-enabled global group.",
            SECURITY_AUDITING,
            Action.GROUP_MEMBER_REMOVED,
            _GROUP_MEMBER,
            MS + "audit-security-group-management",
            "inferred",
            "global",
        ),
        EventSpec(
            4732,
            "A member was added to a security-enabled local group.",
            SECURITY_AUDITING,
            Action.GROUP_MEMBER_ADDED,
            _GROUP_MEMBER,
            MS_PREV + "event-4732",
            "verified",
            "local",
        ),
        EventSpec(
            4733,
            "A member was removed from a security-enabled local group.",
            SECURITY_AUDITING,
            Action.GROUP_MEMBER_REMOVED,
            _GROUP_MEMBER,
            MS + "audit-security-group-management",
            "inferred",
            "local",
        ),
        EventSpec(
            4756,
            "A member was added to a security-enabled universal group.",
            SECURITY_AUDITING,
            Action.GROUP_MEMBER_ADDED,
            _GROUP_MEMBER,
            MS + "audit-security-group-management",
            "inferred",
            "universal",
        ),
        EventSpec(
            4757,
            "A member was removed from a security-enabled universal group.",
            SECURITY_AUDITING,
            Action.GROUP_MEMBER_REMOVED,
            _GROUP_MEMBER,
            MS + "audit-security-group-management",
            "inferred",
            "universal",
        ),
        EventSpec(
            4720,
            "A user account was created.",
            SECURITY_AUDITING,
            Action.ACCOUNT_CREATED,
            (*_USER_TARGET, "SamAccountName"),
            MS + "event-4720",
            "verified",
        ),
        EventSpec(
            4722,
            "A user account was enabled.",
            SECURITY_AUDITING,
            Action.ACCOUNT_ENABLED,
            _USER_TARGET,
            APPX_L,
            "inferred",
        ),
        EventSpec(
            4724,
            "An attempt was made to reset an account's password.",
            SECURITY_AUDITING,
            Action.PASSWORD_RESET,
            _USER_TARGET,
            APPX_L,
            "inferred",
        ),
        EventSpec(
            4725,
            "A user account was disabled.",
            SECURITY_AUDITING,
            Action.ACCOUNT_DISABLED,
            _USER_TARGET,
            APPX_L,
            "inferred",
        ),
        EventSpec(
            4726,
            "A user account was deleted.",
            SECURITY_AUDITING,
            Action.ACCOUNT_DELETED,
            _USER_TARGET,
            APPX_L,
            "inferred",
        ),
        EventSpec(
            4625,
            "An account failed to log on.",
            SECURITY_AUDITING,
            Action.LOGON_FAILURE,
            ("TargetUserName", "TargetDomainName", "Status", "SubStatus", "LogonType", "IpAddress"),
            MS + "event-4625",
            "verified",
        ),
        EventSpec(
            4771,
            "Kerberos pre-authentication failed.",
            SECURITY_AUDITING,
            Action.KERBEROS_PREAUTH_FAILURE,
            ("TargetUserName", "TargetSid", "ServiceName", "Status", "IpAddress"),
            MS + "event-4771",
            "inferred",
        ),
        EventSpec(
            4776,
            "The computer attempted to validate the credentials for an account.",
            SECURITY_AUDITING,
            Action.CREDENTIAL_VALIDATION,
            ("TargetUserName", "Workstation", "Status"),
            MS + "event-4776",
            "inferred",
        ),
        EventSpec(
            4719,
            "System audit policy was changed.",
            SECURITY_AUDITING,
            Action.AUDIT_POLICY_CHANGED,
            (*_SUBJECT, "CategoryId", "SubcategoryId", "SubcategoryGuid", "AuditPolicyChanges"),
            MS + "event-4719",
            "verified",
        ),
        EventSpec(
            1102,
            "The audit log was cleared.",
            EVENTLOG,
            Action.AUDIT_LOG_CLEARED,
            _SUBJECT,
            MS + "event-1102",
            "verified",
            payload="UserData.LogFileCleared",
        ),
        EventSpec(
            4794,
            "An attempt was made to set the Directory Services Restore Mode "
            "administrator password.",
            SECURITY_AUDITING,
            Action.DSRM_PASSWORD_SET,
            _SUBJECT,
            APPX_L,
            "inferred",
        ),
    )
}
