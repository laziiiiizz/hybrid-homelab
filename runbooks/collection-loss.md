# Runbook: Windows events stopped reaching Loki

Rehearsed offline only, on the replay stack with synthetic events. Not yet used on the live DC01.

**Trigger:** `WindowsEventCollectionLost` (no Windows Security events for 5 minutes) or
`WindowsEventHostSilent` (one host quiet for 5 minutes after sending in the last hour).
**Meaning:** treat it as a collection failure, not as a quiet network. While it fires, an
unauthorized group change on DC01 could go unseen.

## Check
1. Is DC01 up? `HostDown` for the DC would explain the silence; follow `runbooks/host-down.md` first.
2. Is Alloy running on DC01? `Get-Service Alloy` should say Running.
3. Is the audit policy still on? `auditpol /get /category:*` should show the subcategories in
   `ad/Set-LabAuditPolicy.ps1` as Success and Failure. A cleared audit policy also stops the stream.
4. Can DC01 reach Loki? The network rule allows only DC01 to LNX01's Loki port.
5. Is Loki taking writes? `curl -s http://127.0.0.1:3100/ready` on LNX01. If not, fix Loki first and leave Alloy
   running: it holds the events it could not send and keeps trying, at most 30 seconds apart.

## Fix
- If Alloy has stopped, start it. It resumes from its bookmark, so events from the gap are sent late,
  with their original TimeCreated, and the alert resolves on the next rule evaluation.
- If Alloy restarted while Loki was down, it skips the events it had read but not sent. Once Loki is ready, run
  `ad/Reset-AlloyBookmark.ps1 -Since <time Loki stopped, UTC>` on DC01. Alloy reads its log again from there, and
  Loki stores events it already has only once. Do it soon: Loki refuses events more than an hour older than the
  newest it has. Then compare DC01's own log with Loki: `ad/Export-LabSecurityLog.ps1`, then
  `hl_evidence collect --dc-log`.
- If the bookmark file is lost, Alloy starts from the newest events: events from the gap are
  then missing from Loki. Record the gap in the drill evidence. Nothing reports it later: Alloy
  drops event types it does not need, so a gap in EventRecordID is normal in Loki. Read the
  Security log on DC01 for that period instead.

## Too many false alarms?
If this fires while DC01 is healthy, the DC may be too quiet for a 5-minute window. Export a quiet
day with `hl_evidence collect` and run `python -m hl_drill silence --export <bundle>/inputs/loki-export.jsonl
--start <ISO> --end <ISO>`: it gives the expected false alerts per day. The model says a DC needs
about 1.4 events per minute for one false alert a day.

## Close
The alert resolves. Run `python -m hl_evidence collect` for the window if this happened during a drill.
