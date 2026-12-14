# Postmortem 02: DNS Server stopped on the domain controller

**Date:** 2026-12-11 (planned drill) · **Impact:** LNX01 could not resolve any name for about 4 minutes · **Severity:** high (the DC is the only DNS server)

## What happened
| Time (UTC) | Event |
|---|---|
| 01:19:12 | Baseline from LNX01: `getent hosts dc01.corp.lab` works |
| 01:19:26 | DNS Server service stopped on DC01 |
| 01:19:57 | LNX01: name lookups fail (`resolve call failed: Connection timed out`) |
| 01:22:59 | Runbook steps on DC01: `ntds`, `kdc`, `netlogon` running, `dns` stopped; `Start-Service DNS`; `corp.lab` resolves to 10.20.1.10 |
| 01:23:28 | LNX01 resolves again |

Most of the 3 minutes between detection and fix was the delay of Azure run-command, the only way into a DC with no public IP.

## Detection
Manual. No alert fired, because nothing scraped the DC: the `windows` job in `monitoring/prometheus.yml` had no exporter to talk to. In production the first signal would have been users.

## Follow-up drill, same day
`ad/Install-WindowsExporter.ps1` now installs windows_exporter 0.32.2 on the DC (SHA256-checked, port 9182 open only to LNX01). Building it found two more faults:
- The alert rule matched the label `name`, but windows_exporter 0.32 labels services `service` and keeps Windows' capitals (`DNS`, `NTDS`, `Kdc`, `Netlogon`). The rule could never fire. Fixed with `service=~"(?i)ntds|dns|kdc|netlogon"`; the promtool test now uses the real label shape and failed before the fix.
- The `cs` collector no longer exists in 0.32, so the exporter stopped at start while msiexec reported success. The script now checks that the service really runs.

Repeat drill: DNS Server stopped at 01:49:59; `DomainControllerServiceDown` was pending by 01:51:16 and firing at 01:52:46 (the rule waits 2 minutes); DNS started at 01:57:15 and the alert cleared by 01:58:06.

## What the drill found in the runbook
1. The event-log step listed the last service events, which were the Software Protection service starting and stopping; the DNS stop at 01:19:26 was not among them. Fixed: filter on event 7036 and the service name.
2. Kerberos kept answering during the outage (`kinit` reached the KDC and said "Password incorrect"), so a working `kinit` is not proof that DNS works. Added as a check step.

## Prevention
- Done: windows_exporter on the DC and a working `DomainControllerServiceDown` alert.
- Prometheus finds the DC by its DNS name, which the DC itself serves. In the repeat drill scrapes kept working during the outage; a longer one may turn this into `HostDown` for the DC instead. Both alerts point at a runbook that starts with the DC's services.
- Known limit stays: one DC is the only DNS server. A second DC is the real fix and doubles the Windows cost.
