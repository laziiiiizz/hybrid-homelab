# Postmortem 03: a full disk that no alert reported

**Date:** 2026-12-11 (planned drill) · **Impact:** none to users; LNX01's root disk sat at 91% for 16 minutes without an alert · **Severity:** high in production, where a full disk stops logins, logs and SSSD caching

## What happened
| Time (UTC) | Event |
|---|---|
| 01:29 | Drill starts. Prometheus already shows the LNX01 target down |
| 01:29:27 | Drill fills LNX01's root disk from 10% to 91% with a file in `/var/tmp` |
| 01:29–01:45 | `DiskAlmostFull` (over 85% for 10 minutes) never fires; it is only pending at t+931s |
| 01:39 | Targets page error: `lookup lnx01.corp.lab on 127.0.0.53:53: no such host` |
| 01:45:28 | Drill removes the file; disk back to 10% |

## Root cause
Prometheus scrapes LNX01 by its domain name, and that name had no DNS record. Azure gives the VM a short hostname (`lnx01`), and SSSD registers a host in AD DNS only under a full name, so the join never created `lnx01.corp.lab`. With the target down there were no disk numbers, so the alert had nothing to evaluate. It went pending late only because the hostname was fixed by hand during the drill, which created the record.

The same check showed two more blind spots: the `windows` job still listed `ws01`, a server that does not exist on Azure, and the DC had no exporter (see postmortem 02).

## Fix
- The `ad_join` role now sets the hostname to `<host>.corp.lab` before the join and restarts SSSD. Proven from the short name again: first run changed 2 tasks, second run changed 0, and `getent hosts lnx01.corp.lab` returned 10.20.1.20.
- `ws01` was removed from `monitoring/prometheus.yml`; the DC target works through `ad/Install-WindowsExporter.ps1`.

Repeat drill after the fix, with all three targets up:

| Time (UTC) | Event |
|---|---|
| 01:58:19 | Disk filled to 91% |
| t+90s | `DiskAlmostFull` pending |
| t+631s | `DiskAlmostFull` firing (10-minute rule plus scrape and evaluation delay) |
| 02:08:50 | File removed, disk at 10% |
| within 30 s | Alert cleared |

## Prevention
- Check the targets page before trusting any alert: an alert rule over a target that is down is silent, not green.
- `runbooks/disk-full.md` covers the fix itself.

## Lesson
The alert rule's tests all passed, because promtool feeds the rule made-up numbers. Only the live drill showed that the real numbers never arrived.
