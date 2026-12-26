# Detection contract between the Homelab pipeline and the correlator

Status: the correlator is built in the identity governance lab (`evidence_pack/correlator.py` and
`evidence_pack/detect.py`). It runs offline against synthetic events, and ran against a live domain
controller and a live midPoint export in the [2026-12-25 drill](evidence/detection-drill-2026-12-25/).

## 1. What Loki holds
- Labels: `source="windowsevent"`, `event_id`, `host` (lower-case DC host name). Nothing else.
- Line: the JSON that `loki.source.windowsevent` emits, minus the rendered message
  (`exclude_event_message = true`). Keys used: `event_id`, `timeCreated`, `eventRecordID`,
  `computer`, `event_data`. The key names were checked against live DC01
  lines on 2026-12-25.
- Timestamp: the event's TimeCreated (`use_incoming_timestamp = true`, plus `stage.timestamp`).
- Allowed event IDs: 4624, 4625, 4740, 4768, 4771, 4776 (routine traffic that keeps the stream
  alive), 4720, 4722, 4725, 4726 (user lifecycle), 4728, 4729, 4732, 4733, 4756, 4757
  (group membership), 4719, 1102 (audit tampering).

## 2. Normalized record the correlator works on (one per group change)
| Field | Type | From | Note |
|---|---|---|---|
| `source_kind` | `ad` | fixed | midPoint audit records carry `midpoint` |
| `source_id` | string | `host:record_id` | identifies the change across runs |
| `event_time` | RFC 3339 UTC | `timeCreated` | before clock-offset correction |
| `action` | `add` or `remove` | event ID | 4728/4732/4756 add, 4729/4733/4757 remove |
| `group` | SID | `TargetSid` | match on SIDs, never names |
| `member` | SID | `MemberSid` | |
| `actor` | SID | `SubjectUserSid` | who made the change |
| `host` | string | label `host` | |
| `record_id` | int | `eventRecordID` | |

## 3. Verdicts
A change matches a midPoint audit record with the same action, group and member, tied to a review
decision, within 120 s plus the measured clock offset. The limit itself counts as inside. One audit
record approves one change, across runs too.

| Verdict | Meaning | Alert |
|---|---|---|
| `AUTHORIZED` | made by the midPoint service account, with an unused matching record | no |
| `UNAUTHORIZED_ACTOR` | made by any other account, even if midPoint approved the same change | yes |
| `UNMATCHED_SERVICE_ACCOUNT` | made by the service account, with no matching record | yes |
| `PENDING` | the window, or the audit export's time to catch up, is still open | no |
| `INCOMPLETE_EVIDENCE` | the audit export is missing, unreadable, short or has rejected rows | yes |

Missing evidence never authorizes a change.

Alloy forwards only the allowed event IDs, so gaps in `eventRecordID` are normal in Loki and prove
nothing. Checking for lost events needs the domain controller's own log export.

## 4. Alerts posted to Alertmanager
`POST /api/v2/alerts`, one alert per change that needs one:

| Label | Value |
|---|---|
| `alertname` | `UnauthorizedAccessChange` (exact; the route matches on it) |
| `verdict` | one of the three alerting verdicts above |
| `severity` | `critical` |
| `host`, `event_id`, `event_record_id` | from the event |
| `target_sid`, `member_sid` | from the event |

`startsAt` is the event's TimeCreated, so latency is webhook receipt minus `startsAt`.

A group change that cannot be parsed raises `AccessChangeUnreadable` with `category="collection"`,
because it is a collection fault and not a verdict.

Delivery: Alertmanager refuses connections while it restarts. The correlator keeps open alerts in
its state file and sends all of them again on every run; Alertmanager deduplicates equal labels.

## 5. Heartbeat
After each complete run the correlator writes one line to Loki with the labels
`source="correlator", host="correlator"`. A failed run writes nothing. `CorrelatorHeartbeatMissing`
fires after 5 minutes without a line (`monitoring/loki/correlator/heartbeat.rules.yml`), and is
loaded only where `loki_expect_correlator` is on.

## 6. What the replay proves
By default the replay posts the verdicts in `monitoring/replay/fixtures/verdicts.json`. That proves
the route and delivery, not detection.

With `--correlator <identity lab checkout>` the replay and the drill run the real correlator on the
events in Loki and a made-up audit export. That tests detection too, but not the audit export
itself. Only the live drill covers the export, and only for approved removals.
