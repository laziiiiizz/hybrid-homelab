# Detection requirements

The detection stack (see [ADR 0001](adr/0001-detection-stack.md)) is built against these requirements. Code, tests and docs cite the IDs.

| ID | Requirement | Acceptance | Checked by | State |
|---|---|---|---|---|
| HL-01 | Replay stack: Loki, Alertmanager and a webhook receiver in Docker, fed with recorded synthetic events | Replay in CI produces the expected alerts for the fixtures; no Azure account needed | `monitoring/replay/`, `python -m hl_replay replay`, CI job `labtools` | Built, runs in CI |
| HL-02 | Alloy reads the Windows Security log with a bookmark and drops every field it does not need | Replayed events carry only the `source`, `event_id` and `host` labels | `monitoring/alloy/`, checks in `labtools/src/hl_replay/replay.py` | Built, checked by the replay |
| HL-03 | A collection-loss rule fires after 5 minutes of silence | The rule test fires after 5 minutes and not before | `monitoring/loki/tests/collection-loss.rules.test.yml` | Built, runs in CI |
| HL-04 | The audit policy logs Security Group Management | Pester asserts the subcategory; the test fails if it is removed | `tests/Set-LabAuditPolicy.Tests.ps1` | Built, runs in CI |
| HL-05 | Only the domain controller may reach the Loki port, and only inside the VNet | `terraform test` proves the source is the domain controller's address, not the Internet | `azure/tests/lab.tftest.hcl`, run `loki_accepts_only_the_dc_inside_the_vnet` | Built |
| HL-06 | The Linux host is resized to fit Loki and Alertmanager | Price re-checked, apply recorded, lab destroyed after the session | `runbooks/lab-session.md` | Done 2026-12-25 on `Standard_B2als_v2`: 740 of 3856 MB in use with everything running ([evidence](evidence/detection-drill-2026-12-25/)) |
| HL-07 | Live detection drill: 20 authorized and 20 unauthorized group changes, plus a collection-loss test | Latency median, p95 and max; false-positive and false-negative counts with Wilson intervals; raw exports kept | `labtools/src/hl_drill/`, [live evidence](evidence/detection-drill-2026-12-25/) | Run live 2026-12-25: 0 of 20 missed, 0 of 21 false alerts, p95 20.3 s, collection-loss alert after 304.5 s. The approved changes were removals only |
| HL-08 | An evidence script collects raw logs, clock offsets, config versions and hashes | The output passes a SHA-256 manifest check in a test | `labtools/src/hl_evidence/`, `labtools/tests/test_evidence.py` | Built |
| HL-09 | Alertmanager config lives in the repo with routing tests | `amtool check-config` passes in CI; every route case is tested | `monitoring/alertmanager/`, `monitoring/alertmanager/tests/routes.test.yml` | Built, runs in CI |
| HL-10 | A timed rebuild drill measures the recovery time (RTO) for losing the domain controller | RTO measured from destroy to 4 passing membership checks, and recorded | `scripts/Invoke-LabRebuildDrill.ps1`, `tests/Invoke-LabRebuildDrill.Tests.ps1`, `labtools/src/hl_rto/` | Script and validator built and tested with a stubbed Terraform; `azure/tests/rebuild.tftest.hcl` checks that the plan keeps the Linux server; not run on Azure (needs a change approval and a paid session) |

The live numbers come from one drill on one day. With 20 unapproved changes and none missed, the 95% interval for the miss rate still reaches 16%.
