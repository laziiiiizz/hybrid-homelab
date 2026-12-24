# Detection requirements

The detection stack (see [ADR 0001](adr/0001-detection-stack.md)) is built against these requirements. Code, tests and docs cite the IDs.

| ID | Requirement | Acceptance | Checked by | State |
|---|---|---|---|---|
| HL-01 | Replay stack: Loki, Alertmanager and a webhook receiver in Docker, fed with recorded synthetic events | Replay in CI produces the expected alerts for the fixtures; no Azure account needed | `monitoring/replay/`, `python -m hl_replay replay`, CI job `labtools` | Built, runs in CI |
| HL-02 | Alloy reads the Windows Security log with a bookmark and drops every field it does not need | Replayed events carry only the `source`, `event_id` and `host` labels | `monitoring/alloy/`, checks in `labtools/src/hl_replay/replay.py` | Built, checked by the replay |
| HL-03 | A collection-loss rule fires after 5 minutes of silence | The rule test fires after 5 minutes and not before | `monitoring/loki/tests/collection-loss.rules.test.yml` | Built, runs in CI |
| HL-04 | The audit policy logs Security Group Management | Pester asserts the subcategory; the test fails if it is removed | `tests/Set-LabAuditPolicy.Tests.ps1` | Built, runs in CI |
| HL-05 | Only the domain controller may reach the Loki port, and only inside the VNet | `terraform test` proves the source is the domain controller's address, not the Internet | `azure/tests/lab.tftest.hcl`, run `loki_accepts_only_the_dc_inside_the_vnet` | Built |
| HL-06 | The Linux host is resized to fit Loki and Alertmanager | Price re-checked, apply recorded, lab destroyed after the session | `runbooks/lab-session.md` | Not done: needs a change approval and a paid Azure session |
| HL-07 | Live detection drill: 20 authorized and 20 unauthorized group changes, plus a collection-loss test | Latency median, p95 and max; false-positive and false-negative counts with Wilson intervals; raw exports kept | `labtools/src/hl_drill/`, `python -m hl_replay drill` | Offline rehearsal only (0 of 20 missed, 0 of 20 false alerts); the live drill has not been run |
| HL-08 | An evidence script collects raw logs, clock offsets, config versions and hashes | The output passes a SHA-256 manifest check in a test | `labtools/src/hl_evidence/`, `labtools/tests/test_evidence.py` | Built |
| HL-09 | Alertmanager config lives in the repo with routing tests | `amtool check-config` passes in CI; every route case is tested | `monitoring/alertmanager/`, `monitoring/alertmanager/tests/routes.test.yml` | Built, runs in CI |
| HL-10 | A timed rebuild drill measures the recovery time (RTO) for losing the domain controller | RTO measured from destroy to 4 passing membership checks, and recorded | `scripts/Invoke-LabRebuildDrill.ps1`, `tests/Invoke-LabRebuildDrill.Tests.ps1`, `labtools/src/hl_rto/` | Script and validator built and tested with a stubbed Terraform; not run on Azure (needs a change approval and a paid session) |

The offline numbers are a rehearsal on the replay stack with synthetic events. They are not a measurement on a live domain controller.
