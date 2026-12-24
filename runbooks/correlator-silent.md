# Runbook: the correlator is silent

**Trigger:** `CorrelatorHeartbeatMissing`, routed to `collection`.
**Meaning:** no correlator run has completed for 5 minutes. Group changes are still collected, but nobody is checking them against midPoint approvals. Do not read the quiet as "no unauthorized changes".

## Find the cause
1. On the machine that runs the correlator, read its last output. `run failed:` names the call that failed.
2. If Loki or Alertmanager refused the connection, check the SSH tunnel first, then `systemctl status loki prometheus-alertmanager` on LNX01.
3. If it stopped on its state file, keep a copy of the file before anything else: it records which approvals were already used.
4. If Loki returned its line limit, there were more group changes in a day than one query can return. Treat that as an incident of its own.

## Recover
5. Start it again with the same `--state` file. It re-reads the last 24 hours, so changes made while it was down are judged now, and alerts that could not be delivered are sent.
6. Confirm that a new line appears: query `{source="correlator"}` in Loki.

If it was down for more than 24 hours, collect the older group changes with `python -m hl_evidence collect` and review them by hand.
