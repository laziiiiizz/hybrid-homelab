# Runbook: HostDown

**Alert:** `up == 0` for 2 minutes on a `linux` or `windows` target.
**Impact:** no metrics from the host; if it is `dc01`, logons and DNS for the whole lab may be failing.

## Check
1. Is the VM running? `Get-VM -Name <host>` on the Hyper-V host (or the Proxmox UI).
2. Does it answer on the network? `Test-NetConnection <host>.corp.lab -Port 9100` (Linux) or `-Port 9182` (Windows).
3. If the VM is up but the port is closed, the exporter is down:
   - Linux: `systemctl status prometheus-node-exporter`
   - Windows: `Get-Service windows_exporter`

## Fix
- VM off: start it and check why it stopped (host memory pressure, Windows update reboot).
- Exporter stopped: start it, then read its log for the reason before closing the alert.
- Firewall: confirm the exporter port is still allowed from `lnx01`.

## Close
The alert clears after the next successful scrape. Note the cause in the change log.
