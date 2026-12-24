# Runbook: AlertmanagerUnreachable

**Alert:** `up{job="alertmanager"} == 0` for 2 minutes.
**Impact:** Prometheus still evaluates rules, but no alert reaches a receiver. This alert itself is only visible in the Prometheus UI (`http://localhost:9090/alerts` on lnx01), because the service that would deliver it is the one that is down.

## Check
1. `systemctl status prometheus-alertmanager` on lnx01. The unit restarts on its own after 5 s (`Restart=always`), so a short gap clears without action.
2. `journalctl -u prometheus-alertmanager -n 50` for the reason (bad config, full disk, port taken).
3. `amtool check-config /etc/prometheus/alertmanager.yml`.
4. `curl -s http://127.0.0.1:9093/-/healthy` from lnx01. It listens on loopback only, so this check fails from any other host by design.

## Fix
- Config error: the file comes from `monitoring/alertmanager/alertmanager.yml` in the repo. Fix it there, let CI run `amtool check-config` and the routing tests, then rerun the `monitoring` play.
- Disk full: free space under `/var/lib/prometheus/alertmanager` (silences and notification state live there).

## Close
The alert clears after the next successful scrape. Check that alerts raised during the gap were delivered (`amtool alert query`), and note the cause in the change log.
