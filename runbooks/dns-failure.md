# Runbook: DomainControllerServiceDown

**Alert:** `ntds`, `dns`, `kdc` or `netlogon` has not been running on a domain controller for 2 minutes.
**Impact:** without these, users cannot log on, computers cannot find the domain and Kerberos tickets fail.

## Check
1. Which service? The alert label `name` says.
2. On the DC: `Get-Service ntds, dns, kdc, netlogon`
3. Why it stopped: `Get-WinEvent -LogName System -MaxEvents 50 | Where-Object ProviderName -eq 'Service Control Manager'`
4. Overall health: `dcdiag /q` (prints only failures) and `Resolve-DnsName corp.lab`.

## Fix
- Start the service: `Start-Service <name>`. `ntds` restart stops `kdc` and `netlogon` too, so start all four.
- If DNS fails to start, check the `DNS Server` event log for zone load errors.
- Clock skew over 5 minutes breaks Kerberos: `w32tm /query /status`, then `w32tm /resync`.

## Close
The alert clears when the service runs again. Run `dcdiag /q` once more and record the cause.
