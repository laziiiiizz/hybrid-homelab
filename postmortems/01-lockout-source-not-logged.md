# Postmortem 01: a lockout whose source could not be found

**Date:** 2026-12-11 (planned drill) · **Impact:** one test user locked out for about a minute · **Severity:** low in the lab, high in production, where an unfound source keeps re-locking the account

## What happened
| Time (UTC) | Event |
|---|---|
| 01:07:22 | Six wrong passwords for `E1007` sent from LNX01 with `kinit` |
| 01:07:27 | DC locks the account (event 4740). The sixth try gets "credentials have been revoked" |
| 01:07–01:08 | Runbook step "from where" finds nothing: 4740 has an empty caller computer and there are no 4771 events |
| 01:08:31 | Account unlocked; source still unknown from the logs |

## Root cause
Windows Server 2025 audits only successful Kerberos logons by default (`auditpol`: "Kerberos Authentication Service: Success"). The event that names the client address of a failed Kerberos logon, 4771, is a failure event, so it was never written. For Kerberos lockouts, 4740 itself carries no caller computer.

## Fix
`ad/Set-LabAuditPolicy.ps1` turns on success and failure auditing for Kerberos Authentication Service, Credential Validation and User Account Management. Terraform runs it on the DC after the account policy, so a rebuilt lab has it from the first apply.

The fix was proven before it was written: set by hand, the next drill (01:10:03) logged 4771 with `ip=::ffff:10.20.1.20`, and the setting survived `gpupdate /force`. Then it was reset to the default and Terraform applied the script, which reported `Changed: Kerberos Authentication Service`; the 01:16:17 lockout traced to 10.20.1.20 (LNX01).

## Prevention
- Pester tests cover the script, including failing loudly when `auditpol` fails.
- `runbooks/user-locked-out.md` documents the 4771 lookup and why 4740 alone is not enough.

## Lesson
A lockout policy without the audit policy that explains lockouts creates tickets nobody can close. Test the runbook, not only the control.
