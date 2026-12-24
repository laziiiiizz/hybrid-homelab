# Detection catalog (generated; do not edit by hand)

Status `candidate` = tested against synthetic fixtures only, never against live logs. `pending` = depends on an open design question.

| Rule | Title | Severity | Classification | Response | ATT&CK | Status |
|---|---|---|---|---|---|---|
| HL-DET-001 | Member added to a privileged group | high | privileged-access-change | page | T1098.007 | candidate |
| HL-DET-002 | Member removed from a privileged group | low | privileged-access-revocation | notify | - | candidate |
| HL-DET-003 | Watched group membership changed (approval check by correlator) | medium | requires-approval-check | handoff-correlator | T1098.007 | candidate |
| HL-DET-004 | System audit policy changed | high | defense-evasion | page | T1562.002 | candidate |
| HL-DET-005 | Security audit log cleared | critical | defense-evasion | page | T1070.001 | candidate |
| HL-DET-006 | DSRM administrator password set attempt | high | privileged-credential-change | page | T1098 | candidate |
| HL-DET-007 | New account added to a privileged group within the window | critical | privileged-access-change | page | T1136.001/T1136.002 | candidate |
| HL-DET-008 | Repeated logon failures for one account on one host | medium | credential-access | ticket | T1110.001 | candidate |
| HL-DET-009 | sudo denied | medium | privilege-escalation-attempt | ticket | T1548.003 | candidate |
| HL-DET-011 | Conflicting duplicate: same record id, different content | high | evidence-integrity | ticket | - | candidate (raised by the engine during dedupe) |
| HL-DET-010 | Collection loss: record-id gap or silence | medium | collection-loss | ticket | - | pending (owner of the check not decided) |

## Windows event grounding

`verified` = field list read on the cited Microsoft page on 2026-12-20. `inferred` = same subcategory schema; that event's own page was not read.

| Event | Title | Provider | Required fields | Grounding | Source |
|---|---|---|---|---|---|
| 1102 | The audit log was cleared. | Microsoft-Windows-Eventlog | SubjectUserSid, SubjectUserName, SubjectDomainName, SubjectLogonId | verified | https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-1102 |
| 4625 | An account failed to log on. | Microsoft-Windows-Security-Auditing | TargetUserName, TargetDomainName, Status, SubStatus, LogonType, IpAddress | verified | https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625 |
| 4719 | System audit policy was changed. | Microsoft-Windows-Security-Auditing | SubjectUserSid, SubjectUserName, SubjectDomainName, SubjectLogonId, CategoryId, SubcategoryId, SubcategoryGuid, AuditPolicyChanges | verified | https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4719 |
| 4720 | A user account was created. | Microsoft-Windows-Security-Auditing | TargetUserName, TargetDomainName, TargetSid, SubjectUserSid, SubjectUserName, SubjectDomainName, SubjectLogonId, SamAccountName | verified | https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4720 |
| 4722 | A user account was enabled. | Microsoft-Windows-Security-Auditing | TargetUserName, TargetDomainName, TargetSid, SubjectUserSid, SubjectUserName, SubjectDomainName, SubjectLogonId | inferred | https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/appendix-l--events-to-monitor |
| 4724 | An attempt was made to reset an account's password. | Microsoft-Windows-Security-Auditing | TargetUserName, TargetDomainName, TargetSid, SubjectUserSid, SubjectUserName, SubjectDomainName, SubjectLogonId | inferred | https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/appendix-l--events-to-monitor |
| 4725 | A user account was disabled. | Microsoft-Windows-Security-Auditing | TargetUserName, TargetDomainName, TargetSid, SubjectUserSid, SubjectUserName, SubjectDomainName, SubjectLogonId | inferred | https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/appendix-l--events-to-monitor |
| 4726 | A user account was deleted. | Microsoft-Windows-Security-Auditing | TargetUserName, TargetDomainName, TargetSid, SubjectUserSid, SubjectUserName, SubjectDomainName, SubjectLogonId | inferred | https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/appendix-l--events-to-monitor |
| 4728 | A member was added to a security-enabled global group. | Microsoft-Windows-Security-Auditing | MemberName, MemberSid, TargetUserName, TargetDomainName, TargetSid, SubjectUserSid, SubjectUserName, SubjectDomainName, SubjectLogonId, PrivilegeList | inferred | https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-security-group-management |
| 4729 | A member was removed from a security-enabled global group. | Microsoft-Windows-Security-Auditing | MemberName, MemberSid, TargetUserName, TargetDomainName, TargetSid, SubjectUserSid, SubjectUserName, SubjectDomainName, SubjectLogonId, PrivilegeList | inferred | https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-security-group-management |
| 4732 | A member was added to a security-enabled local group. | Microsoft-Windows-Security-Auditing | MemberName, MemberSid, TargetUserName, TargetDomainName, TargetSid, SubjectUserSid, SubjectUserName, SubjectDomainName, SubjectLogonId, PrivilegeList | verified | https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4732 |
| 4733 | A member was removed from a security-enabled local group. | Microsoft-Windows-Security-Auditing | MemberName, MemberSid, TargetUserName, TargetDomainName, TargetSid, SubjectUserSid, SubjectUserName, SubjectDomainName, SubjectLogonId, PrivilegeList | inferred | https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-security-group-management |
| 4756 | A member was added to a security-enabled universal group. | Microsoft-Windows-Security-Auditing | MemberName, MemberSid, TargetUserName, TargetDomainName, TargetSid, SubjectUserSid, SubjectUserName, SubjectDomainName, SubjectLogonId, PrivilegeList | inferred | https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-security-group-management |
| 4757 | A member was removed from a security-enabled universal group. | Microsoft-Windows-Security-Auditing | MemberName, MemberSid, TargetUserName, TargetDomainName, TargetSid, SubjectUserSid, SubjectUserName, SubjectDomainName, SubjectLogonId, PrivilegeList | inferred | https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-security-group-management |
| 4771 | Kerberos pre-authentication failed. | Microsoft-Windows-Security-Auditing | TargetUserName, TargetSid, ServiceName, Status, IpAddress | inferred | https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4771 |
| 4776 | The computer attempted to validate the credentials for an account. | Microsoft-Windows-Security-Auditing | TargetUserName, Workstation, Status | inferred | https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4776 |
| 4794 | An attempt was made to set the Directory Services Restore Mode administrator password. | Microsoft-Windows-Security-Auditing | SubjectUserSid, SubjectUserName, SubjectDomainName, SubjectLogonId | inferred | https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/plan/appendix-l--events-to-monitor |

## Linux line grounding

`verified` = format read in the cited manual. `representative` = upstream wording; confirm against the Linux host's own log.

| Pattern | Action | Grounding | Source |
|---|---|---|---|
| sshd_accepted | logon_success | representative | OpenSSH sshd auth log |
| sshd_failed | logon_failure | representative | OpenSSH sshd auth log |
| sudo_denied | priv_escalation_failure | verified | https://sudo.ws/man/1.9.5/sudoers.man.html (LOG FORMAT) |
| sudo_accepted | priv_escalation_success | verified | https://sudo.ws/man/1.9.5/sudoers.man.html (LOG FORMAT) |
| usermod_add | group_member_added | representative | shadow-utils usermod |
| usermod_del | group_member_removed | representative | shadow-utils usermod |
| gpasswd_add | group_member_added | representative | shadow-utils gpasswd |
| gpasswd_del | group_member_removed | representative | shadow-utils gpasswd |
| useradd | account_created | representative | shadow-utils useradd |
