# Runbook: unauthorized privileged group change

**Trigger:** `UnauthorizedAccessChange` from the correlator, routed to `detections`.
**Meaning:** an account was added to a watched group without a matching approval. Until it is
removed and the removal is proven, that account holds the access.

## Contain
1. Read the alert labels: `member_sid`, `target_sid`, `verdict`, `event_record_id`.
2. Confirm the grant on DC01 (`Get-ADGroupMember` on the group). If it is still there and nobody
   can show an approval, record a REVOKE decision with its time (the review decision file that
   `hl_iga proof` reads) and remove the membership through the normal path (midPoint for payment
   groups in MidPoint mode, the HR sync otherwise).

## Evidence
3. Collect the window from 30 minutes before the grant to 30 minutes after the removal:
   ```
   python -m hl_evidence collect --out evidence/<incident-id> --drill-id <incident-id> \
     --start <ISO UTC> --end <ISO UTC> --clock-peer <dc01>:123
   ```
4. Take the after-snapshot of the directory and run `python -m hl_iga proof <ad-proof dir>`.
   RV-01 must report the membership gone.
5. Write `incident.json`: `member_sid`, `group_sid`, `decided_at` (ISO UTC), `verified`
   (true only if RV-01 passed), then build the timeline:
   ```
   python -m hl_ir timeline --bundle evidence/<incident-id> --incident incident.json --markdown timeline.md
   ```
   Exit 0 means every stage is evidenced and in order. Exit 1 lists the gaps; exit 2 means the
   bundle fails its SHA256SUMS check and must not be used.

## Close
Every gap in `timeline.md` is either fixed (for example a missing removal event, which means the
audit policy or collection failed) or explained in the incident record. Keep the bundle, the proof
output and `timeline.md` together in the ad-proof folder.

Practice: `python -m hl_ir exercise --out ex --variant no-removal` builds a synthetic bundle with a
planted gap.
