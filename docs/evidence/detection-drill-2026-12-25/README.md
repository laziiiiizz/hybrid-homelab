# Live detection drill, 2026-12-25

DC01 and LNX01 ran on Azure. midPoint 4.11.1 ran in Docker on the admin's machine and reached DC01 over LDAPS through an SSH tunnel. All people are fake.

| Measure | Result | Limit |
|---|---|---|
| Unapproved changes missed | 0 of 20 (95% Wilson interval 0 to 16.1%) | 0 |
| False alerts on approved changes | 0 of 21 (95% Wilson interval 0 to 15.5%) | 0 |
| Change to alert | median 12.0 s, p95 20.3 s, max 21.5 s | p95 under 300 s |
| Collector stopped to alert received | 304.5 s | 300 to 420 s |
| Collector started to resolved alert | 123.9 s | none set |
| Security events missing from Loki | 0 of 153 | 0 |
| LNX01 memory in use, everything running | 740 of 3856 MB | none set |

## What happened (UTC)
| Time | Event |
|---|---|
| 18:29:18 to 18:32:17 | A script on DC01 added 10 members and removed 10, outside midPoint |
| 18:34:20 to 18:42:21 | Alloy stopped on DC01; the 23 events from this gap arrived after the restart |
| 18:48:19 to 18:48:30 | midPoint removed the 21 members the reviewer had revoked |

## Limits
- The approved changes are all removals, because a midPoint review can only take access away. An approved addition was not tested.
- The correlator ran on the admin's machine about every 18 seconds, and the alert times include that wait.
- One account (`SYSTEM` on DC01) made all the unapproved changes.
- One reviewer decided every item, signed in as the midPoint administrator.
- The plan had 20 approved removals. The reviewer also revoked E1005, so A21 was added to the list before midPoint made any change.
- The outage was a stopped collector. A long Loki or Alertmanager outage was not tested on the live lab.
- The DC01 rebuild drill (HL-10) was not run.

## Score it again
From `labtools/src`:

```powershell
$e = "../../docs/evidence/detection-drill-2026-12-25"
python -m hl_drill score --live --record $e/drill-record.json --deliveries $e/webhook-received.jsonl --offset-s 0.000162
```

The full bundle, with DC01's Security log and the Loki export, is kept outside the repo. The SHA-256 of its `SHA256SUMS` file is
`dea6370cae2bd4255c606bc7bfd9a263b4b3058ddd2174e9971e7225160af529`.
