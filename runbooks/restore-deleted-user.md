# Runbook: user deleted by mistake

**Trigger:** someone deleted an account that should still exist, or a user reports "my account doesn't exist".
**Needs:** the AD Recycle Bin, turned on by `ad/Enable-LabRecycleBin.ps1`. Deleted objects stay restorable for 180 days by default.

## Check
1. Is it really gone, or only disabled? On the DC: `Get-ADUser -Filter "SamAccountName -eq '<sam>'" -Properties Enabled`
   A disabled account in `Corp/Disabled` is a leaver from the HR feed. Do not restore it; ask HR.
2. Find the deleted object: `Get-ADObject -Filter "samAccountName -eq '<sam>'" -IncludeDeletedObjects -Properties whenChanged, lastKnownParent`
3. Who deleted it: event 4726 in the Security log, logged because `ad/Set-LabAuditPolicy.ps1` audits user account changes.

## Fix
- `Get-ADObject -Filter "samAccountName -eq '<sam>'" -IncludeDeletedObjects | Restore-ADObject`
- If the parent OU was deleted too, restore the OU first; `lastKnownParent` names it.
- The account comes back with its password and groups, so the user does not need a reset.

## Close
`Get-ADUser <sam> -Properties memberOf, Enabled` shows the account enabled, in its old OU and in its old groups.
Run `ad/Sync-LabDirectory.ps1 -WhatIf` to check that the account still matches the HR feed.

## Lab drill
E1001 (2 groups) was deleted and restored by script at 02:07:53 UTC on 2026-12-11. The restore took 0.1 s and kept the groups, the OU and the enabled state.
