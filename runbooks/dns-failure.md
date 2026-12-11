# Runbook: DomainControllerServiceDown

**Alert:** `ntds`, `dns`, `kdc` or `netlogon` has not been running on a domain controller for 2 minutes.
**Impact:** without these, users cannot log on, computers cannot find the domain and Kerberos tickets fail.

## Check
1. Which service? The alert label `name` says.
2. On the DC: `Get-Service ntds, dns, kdc, netlogon`
3. When it stopped: `Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Service Control Manager'; Id = 7036 } -MaxEvents 200 | Where-Object Message -like '*DNS Server*'`
   Filter by service name: the last few service events are usually other services starting and stopping.
4. Overall health: `dcdiag /q` (prints only failures) and `Resolve-DnsName corp.lab`.
5. From a client, test name lookup itself (`getent hosts dc01.corp.lab`). A working `kinit` does not prove DNS is up: in the drill, Kerberos still answered while every name lookup failed.

## Fix
- Start the service: `Start-Service <name>`. `ntds` restart stops `kdc` and `netlogon` too, so start all four.
- If DNS fails to start, check the `DNS Server` event log for zone load errors.
- Clock skew over 5 minutes breaks Kerberos: `w32tm /query /status`, then `w32tm /resync`.

## Close
The alert clears when the service runs again. Run `dcdiag /q` once more and record the cause.
