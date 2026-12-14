# Runbook: user locked out

**Trigger:** a user reports "account locked" or "credentials revoked".
**Policy:** 5 bad passwords within 15 minutes lock the account for 15 minutes (`ad/Set-LabAccountPolicy.ps1`).

## Check
1. Is it locked? On the DC: `Get-ADUser <sam> -Properties LockedOut, BadLogonCount, LastBadPasswordAttempt`
2. When: `Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4740 } -MaxEvents 5`
   For a Kerberos lockout the event's caller computer is empty, so the source comes from step 3.
3. From where: `Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4771 } -MaxEvents 20 | Where-Object { $_.Properties[0].Value -eq '<sam>' }`
   Property 6 is the client address and property 4 the failure code: `0x18` bad password, `0x12` account locked or disabled.
   These events exist only because `ad/Set-LabAuditPolicy.ps1` audits failed Kerberos logons; Windows does not by default.
4. Map the address to a machine: `Resolve-DnsName <ip>` or the lab address plan (10.20.1.20 is LNX01).

## Fix
- Stop the source first: a saved password in a service, a mapped drive or an old phone keeps locking the account again.
- Then unlock: `Unlock-ADAccount -Identity <sam>`
- If the user forgot the password, reset it and set "change at next logon".

## Close
`Get-ADUser <sam> -Properties LockedOut` shows `False` and no new 4771 events arrive from the source for 15 minutes.
