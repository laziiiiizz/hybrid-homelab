# ADR 0001: Detection stack for unauthorized access changes

Status: accepted (2026-12-18). The LNX01 resize is deferred until live detection testing. Nothing is deployed.

## Context

The lab can already grant and revoke payment access two ways: midPoint over LDAPS after a manager review, or anyone with rights in AD. Nothing notices the second way. The goal is one detection: a change to `Payments-Initiate` or `Payments-Approve` that midPoint did not make on an approved decision raises an alert, and a change midPoint did make on an approved decision does not.

Requirements this decision must meet:

1. Collect AD group membership events (4728, 4729, 4732, 4733, 4756, 4757) from DC01.
2. Tell an approved midPoint change from anything else using two pieces of evidence: the AD event's actor is the midPoint service account, and midPoint's audit log has a matching record (same group, same member, within a time window) tied to a recorded review decision. A change by the midPoint account with no matching audit record is treated as misuse of that account, not as approved.
3. Raise an alert when log collection stops, so silence is never read as "no changes".
4. Positive and negative tests that run in CI without Azure, plus live experiments that measure detection latency and false positives.
5. Detection only. Nothing in the detection stack changes AD, midPoint or AWS.

## Measured limits (2026-12-18)

| Resource | Value | How measured |
|---|---|---|
| Laptop | 15.7 GB RAM, 4.1 GB free with normal work open, 8 cores, 740 GB free disk; Docker Desktop installed | `Win32_ComputerSystem`, `Win32_OperatingSystem`, `Get-PSDrive` |
| LNX01 (`Standard_B2ats_v2`) | 2 vCPU, 1 GiB RAM | `az vm list-sizes --location swedencentral` |
| DC01 (`Standard_B2als_v2`) | 2 vCPU, 4 GiB RAM | same |
| Allowed LNX01 upgrade (`Standard_B2als_v2`) | 2 vCPU, 4 GiB RAM, already accepted by `linux_size` validation | `azure/variables.tf:67` |
| Regional quota | 6 vCPU; DC01 + LNX01 use 4 | `azure/variables.tf:55` |
| Expected log volume | well under 1 GB a day (one DC, 50 users) | estimate |

## Options

### A. Wazuh (single node)

- Hardware: the documentation asks for at least 4 CPU cores, 8 GB RAM and 50 GB of storage for a single-node Docker deployment, and `vm.max_map_count` of 262144 on the host.
- Fit: a 4-core VM next to DC01 and LNX01 needs 8 vCPU, over the 6-vCPU quota. A 2-core, 8 GB `Standard_B2as_v2` fits the quota but is below the documented minimum. The laptop has about 4 GB free.
- Security: the strongest out of the box (Windows decoders, file integrity, vulnerability detection). Its active response feature would have to stay off to keep requirement 5.
- Correlation with midPoint: needs custom decoders and rules for midPoint's audit log. Possible, but most of the rule logic would live in Wazuh XML.
- Testing offline: `wazuh-logtest` can test rules, but only inside a running manager.

### B. Loki with Grafana Alloy

- Hardware: Loki in single-binary mode, Alertmanager and the existing Prometheus fit on LNX01 after the allowed upgrade to 4 GiB. Alloy runs on DC01 and reads the Security log with `loki.source.windowsevent`.
- Fit: no new VM, no quota change. One variable change (`linux_size`) and one firewall rule (DC01 to LNX01 on the Loki port).
- Security: not a SIEM. Loki stores and searches logs and its ruler alerts on LogQL queries, but LogQL cannot join two log streams. The midPoint check (requirement 2) must therefore be done by a separate correlator.
- Reuse: Alertmanager is already an open gap in this repo, and alert rules for collection loss (`absent_over_time`) fit the existing Prometheus rule tests.
- Testing offline: the correlator is plain code with fixtures; Loki and Alloy can run in Docker in CI with recorded events.

### C. Microsoft Sentinel

- Hardware: none on our side; it runs on a Log Analytics workspace.
- Cost: the first 10 GB a day are free for 31 days. After the trial, ingestion is billed per GB on pay-as-you-go; at this lab's volume that is small, but the per-GB rate was not confirmed for this ADR. The trial clock also limits when live experiments can happen.
- Fit: the lab is already in Azure, so DC01 events can be collected with the Azure Monitor Agent. midPoint runs on the laptop, so its audit records would need the Logs Ingestion API and a custom table, which needs app credentials. This subscription's tenant does not let this account register apps (see README, Known limits), so that path is likely blocked.
- Security: KQL can join AD events with the midPoint table directly, which suits requirement 2 best, and Sentinel is a common enterprise SIEM.
- Testing offline: KQL rules cannot run without the workspace, so a reviewer cannot repeat the tests without an Azure account.

## Comparison

| Criterion | Wazuh | Loki + Alloy | Sentinel |
|---|---|---|---|
| Fits measured hardware and quota | No | Yes, after the allowed LNX01 size change | Yes |
| Running cost while the lab is up | new 8 GB VM | LNX01 size change only | trial, then per GB |
| Integration with midPoint audit | custom decoders | separate correlator | custom table, app registration likely blocked |
| Security capability | full SIEM | log search and alerting only | full SIEM |
| Tests a reviewer can repeat without Azure | partly | yes | no |
| Career fit (career database, 109 saved jobs) | "SIEM" appears in 4 jobs, Splunk in 1, Sentinel, Wazuh, Loki and Grafana in 0 | same | same |

The career database asks for SIEM and incident response skills in general, not for one product. The transferable skills are writing a detection rule, testing it both ways, measuring it, and running the response. Any of the three can show that, so career fit does not decide this.

## Decision

Option B: Loki with Grafana Alloy for collection, storage and alert routing, plus a small correlator for the midPoint authorization check.

- Wazuh is out on measured hardware and quota, not on merit.
- Sentinel is the better SIEM but its key integration likely needs an app registration this tenant refuses, its tests cannot be repeated without Azure, and its free period would be used up by a lab that runs a few hours a week. It stays the documented alternative if the lab moves to a tenant with app registration rights.
- The correlator belongs in the identity governance lab, which already parses midPoint exports and owns the question "was this access change approved?". Collection, Loki, Alertmanager and the rules for collection loss belong in this repo.

## Consequences

- LNX01 moves from `Standard_B2ats_v2` to `Standard_B2als_v2`. That is a cloud change and needs a change approval with a price check first.
- New open port: DC01 to LNX01 for Loki, inside the VNet only.
- Loki has no authentication in single-binary mode, so it listens only on the VNet address, like Prometheus today.
- Detection depends on DC01's audit policy for security group management; `ad/Set-LabAuditPolicy.ps1` gains that subcategory and a Pester test.
- The correlator is the security-relevant logic, so it gets positive tests (unauthorized add, add by the midPoint account with no audit record, add outside the time window) and negative tests (approved midPoint add and removal).

## How it will be verified

| Measure | Experiment |
|---|---|
| Detection latency | event time on DC01 to alert received, over at least 20 unauthorized changes |
| False positives | at least 20 approved midPoint changes; count alerts |
| Missed detections | the same 20 unauthorized changes; count misses |
| Collection loss | stop Alloy on DC01; time until the collection-loss alert fires |
| Correlator unavailable | stop the correlator; the collection-loss style alert for the correlator fires instead of silence |

Results go into a committed evidence folder with raw exports, not only into prose.

## Design details

### Event normalization

Alloy parses each Security event on DC01 and the correlator maps both sources to one record:

| Field | AD source | midPoint source |
|---|---|---|
| `event_time` (UTC) | `TimeCreated` | audit `timestamp` |
| `action` | `add` (4728, 4732, 4756) or `remove` (4729, 4733, 4757) | assignment added or removed in the audit delta |
| `group` | `TargetSid` | the AD group's SID, read from the resource shadow |
| `member` | `MemberSid` | the user's AD account SID |
| `actor` | `SubjectUserSid` | initiator and channel |
| `source_id` | host + `EventRecordID` | audit event identifier |

Matching uses SIDs, not names, so a rename cannot break or fake a match. Loki labels stay few (`source`, `event_id`, `host`); everything else lives in the log line to keep label cardinality low.

### Correlation rules

Each AD change gets exactly one verdict:

| Verdict | Condition | Alert |
|---|---|---|
| `AUTHORIZED` | actor is the midPoint service account, and a midPoint audit record with the same action, group and member exists within the window and points to a recorded review decision | no |
| `UNAUTHORIZED_ACTOR` | actor is anyone else | yes |
| `UNMATCHED_SERVICE_ACCOUNT` | actor is the midPoint account but no matching audit record exists | yes, as suspected credential misuse |
| `PENDING` | inside the window, midPoint record not seen yet | not yet; becomes one of the above when the window closes |
| `INCOMPLETE_EVIDENCE` | the midPoint audit could not be read | yes; never silently authorized |

The rule fails closed: missing evidence produces an alert, not an approval.

### Time

- DC01 keeps domain time from the Azure host. LNX01 runs chrony. midPoint uses the laptop or home PC clock.
- Correlation uses each event's own timestamp, never the time Loki received it.
- Every live run records clock offsets (`w32tm /stripchart` on DC01, `chronyc tracking` on LNX01, the workstation's offset against the same NTP source) in the evidence folder.
- The match window is 120 seconds plus the largest offset measured in that run. Tests cover both edges of the window.

### Duplicate and missing events

- AD events are deduplicated on host + `EventRecordID`, and midPoint records on their audit identifier. A replayed event yields the same verdict once, not twice.
- Alloy keeps a bookmark file on DC01, so a restart resumes where it stopped.
- The correlator checks `EventRecordID` for gaps per host. A gap is reported as a collection problem, because a missing record might be the change.
- The Security log is sized so a lab session cannot overwrite unread events. Its size goes into the evidence folder.

### Latency measurement

Latency runs from the event's `TimeCreated` on DC01 to the moment the alert webhook is received, corrected by the measured clock offset. Each run reports the median, 95th percentile and maximum, and how many events were measured.

### False-positive and false-negative testing

- Offline: correlator fixtures cover every verdict above and both window edges, plus replayed duplicates and a gap.
- Live: at least 20 approved midPoint changes and at least 20 unauthorized ones (direct changes by an admin, and changes by the midPoint account made outside midPoint).
- Counts are reported with a Wilson interval. At this sample size the interval is wide and is reported as such.

### Retention and sensitive data

- Loki keeps logs for 7 days in the lab.
- All identities are synthetic. Alloy drops fields the detection does not use.
- Loki and Alertmanager listen on the VNet address only and have no login, the same as Prometheus today. That is acceptable for a lab with fake data and would not be for real data.
- Evidence exports are scrubbed of subscription IDs and public IPs before they are committed.

### Failure and recovery

- Loki, Alertmanager and the correlator run as systemd services with restart on failure. Alloy runs as a Windows service with recovery actions.
- Collection loss: an `absent_over_time` rule fires when DC01 sends nothing for 5 minutes. Windows logs at least one event in that time, from routine Kerberos and logon activity.
- Correlator failure: the correlator writes a heartbeat line each run, and a missing heartbeat raises an alert.
- If Alertmanager itself is down, nothing in the lab can raise an alert. That gap is accepted and written down; fixing it would need a receiver outside the lab.

### Resources and cost

| | Today | After resize |
|---|---|---|
| LNX01 size | `Standard_B2ats_v2`, 1 GiB | `Standard_B2als_v2`, 4 GiB |
| LNX01 price (Linux, swedencentral) | $0.00972/h | $0.0389/h |
| DC01 price (Windows `Standard_B2als_v2`) | $0.0481/h | $0.0481/h |
| Both VMs | $0.0578/h | $0.0870/h (+$0.029/h) |

Prices come from the Azure retail prices API, checked 2026-12-18; disks and the public IP are extra. Ten lab hours a week adds about $0.29 a week. Memory use of Prometheus, Loki and Alertmanager on LNX01 is measured in the first live run and recorded, not assumed.

Alternative without a resize: run Loki, Alertmanager and the correlator on the home PC, with Alloy on DC01 sending through the existing SSH tunnel. That saves the cost but adds a fragile tunnel to the detection path, so it is kept as a fallback.

### Running it without Azure

A Docker Compose setup with Loki, Alertmanager, the correlator and a webhook receiver replays recorded, synthetic Security events and midPoint audit records through Loki's push API. CI runs the same replay. A reviewer needs Docker and no cloud account.

### What this is not

Loki with a correlator is a single detection with honest measurements, not a SIEM. Compared with Sentinel, Splunk or Wazuh it has no ready detection content, no threat intelligence, no case management, no user behaviour analytics, no login on its APIs in this setup, and no tested scale or long retention. The project claims one detection use case, measured end to end, and nothing more.

## Sources

- Wazuh documentation, Docker deployment: https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html
- Grafana, `loki.source.windowsevent`: https://grafana.com/docs/agent/latest/flow/reference/components/loki.source.windowsevent/
- Grafana, Loki overview (ruler): https://grafana.com/docs/loki/latest/get-started/overview/
- Microsoft, Sentinel billing: https://learn.microsoft.com/en-us/azure/sentinel/billing
