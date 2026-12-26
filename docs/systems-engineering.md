# Systems engineering

This page traces system requirements to the design elements that meet them.
Each row shows how the requirement is checked, demonstrated, inspected, or analyzed.

## Requirements traceability

| ID | Requirement | Design element | Verified by | Method |
|---|---|---|---|---|
| R-01 | At the next HR sync, a leaver is disabled and loses managed groups. | [Directory planner](../ad/LabDirectory.psm1) | It "moves, disables and strips managed groups from a new leaver but keeps other groups" in [LabDirectory.Tests.ps1](../tests/LabDirectory.Tests.ps1) | T |
| R-02 | The HR title grants Linux-Admins to active systems administrators, and that group controls Linux login and sudo. | [AD join role](../ansible/roles/ad_join/tasks/main.yml), [directory planner](../ad/LabDirectory.psm1) | It "gives an active systems administrator Linux admin rights and takes them from a leaver" in [LabDirectory.Tests.ps1](../tests/LabDirectory.Tests.ps1) | T |
| R-03 | The domain controller has no public IP. | [DC network interface](../azure/dc.tf) | run "dc_has_no_public_ip" in [lab.tftest.hcl](../azure/tests/lab.tftest.hcl) | T |
| R-04 | The only way in from outside the network is SSH from the configured admin CIDR, and Linux requires key authentication. Inside it, only DC01 may reach Loki. | [Network rules](../azure/main.tf), [Linux VM](../azure/linux.tf) | run "only_ssh_from_admin_is_allowed_in" and run "ssh_password_login_is_off" in [lab.tftest.hcl](../azure/tests/lab.tftest.hcl) | T |
| R-05 | Both servers use encryption at host. | [DC VM](../azure/dc.tf), [Linux VM](../azure/linux.tf) | run "disks_encrypted_at_host" in [lab.tftest.hcl](../azure/tests/lab.tftest.hcl) | T |
| R-06 | One apply orders DC promotion, reboot, DNS readiness, and Linux creation safely. | [DC build](../azure/dc.tf), [Linux build](../azure/linux.tf) | [CI build-order graph check](../.github/workflows/ci.yml) and run "network_dns_is_the_dc" in [lab.tftest.hcl](../azure/tests/lab.tftest.hcl) | A/T |
| R-07 | The domain password and lockout policy are set from code. | [Account policy script](../ad/Set-LabAccountPolicy.ps1) | run "account_policy_is_applied_by_script" in [lab.tftest.hcl](../azure/tests/lab.tftest.hcl) and It "sets length 14 and locks out after 5 bad tries for 15 minutes" in [Set-LabAccountPolicy.Tests.ps1](../tests/Set-LabAccountPolicy.Tests.ps1) | T |
| R-08 | After a lockout, failed Kerberos auditing records the source machine. | [Audit policy script](../ad/Set-LabAuditPolicy.ps1) | It "turns on failure auditing for Kerberos logons, which name the source address of a lockout" in [Set-LabAuditPolicy.Tests.ps1](../tests/Set-LabAuditPolicy.Tests.ps1); [lockout drill](../postmortems/01-lockout-source-not-logged.md) | T/D |
| R-09 | A stopped domain controller service raises an alert within minutes. | [Alert rule](../monitoring/alert.rules.yml) | [Prometheus rule cases](../monitoring/tests/alert.rules.test.yml); [DNS outage drill](../postmortems/02-dns-server-stopped.md) | T/D |
| R-10 | A disk above 85% raises an alert when its host is being scraped. | [Alert rule](../monitoring/alert.rules.yml) | [Prometheus rule cases](../monitoring/tests/alert.rules.test.yml); [disk alert drill](../postmortems/03-disk-alert-never-fired.md) | T/D |
| R-11 | An accidentally deleted user can be restored with its groups. | [Recycle Bin script](../ad/Enable-LabRecycleBin.ps1), [restore runbook](../runbooks/restore-deleted-user.md) | run "recycle_bin_is_enabled_by_script" in [lab.tftest.hcl](../azure/tests/lab.tftest.hcl); It "turns the Recycle Bin on for the whole forest" in [Enable-LabRecycleBin.Tests.ps1](../tests/Enable-LabRecycleBin.Tests.ps1); [restore drill](../runbooks/restore-deleted-user.md) | T/D |
| R-12 | WhatIf lists planned directory changes without applying them. | [Directory sync](../ad/Sync-LabDirectory.ps1) | It "-WhatIf lists each change against the live directory and applies nothing" in [Sync-LabDirectory.Tests.ps1](../tests/Sync-LabDirectory.Tests.ps1) | T |
| R-13 | When midPoint owns payment groups, HR sync does not restore a revoked payment role. | [Payment ownership sync](../ad/Sync-LabDirectory.ps1) | It "keeps a reviewed role revoked when midPoint owns payments" in [Sync-LabDirectory.Tests.ps1](../tests/Sync-LabDirectory.Tests.ps1); [live integration evidence](https://github.com/laziiiiizz/identity-governance-lab/tree/main/evidence/ad-proof) | T/D |
| R-14 | Nightly shutdown limits VM runtime, and a separate budget is configured. | [Shutdown schedules](../azure/dc.tf), [budget](../azure/guardrails/main.tf) | run "both_vms_shut_down_nightly" in [lab.tftest.hcl](../azure/tests/lab.tftest.hcl); inspect the [budget configuration](../azure/guardrails/main.tf) | T/I |

Method: T = automated test; D = live lab demonstration; I = configuration inspection; A = analysis. The budget has no automated test.

Scope note: the example uses a /32, but [CIDR validation](../azure/variables.tf) permits /29 or narrower; a single-address-only rule is not enforced.

## Trade study: one domain controller or two

| Option | Windows cost | Available if a DC is down | AD DNS correctness | Complexity |
|---|---|---|---|---|
| One DC | One Windows VM at $0.048/h | No; Linux loses name resolution | Correct while the DC is up | Lowest |
| Two DCs | Two Windows VMs; Windows compute cost doubles | Better; the second DC addresses the single-server outage | Correct when both serve the AD domain | Higher |
| One DC plus Azure DNS as a second resolver | One Windows VM at $0.048/h, plus resolver cost not stated here | DNS may answer, but the DC outage remains | Wrong for AD lookups | Misleading fallback |

Source: [Known limits](../README.md#known-limits) and [What it costs](../README.md#what-it-costs). Cost is the README's Windows VM compute estimate.

- Keep one DC while cost is the priority, and document its DNS outage risk.
- For availability with correct AD lookups, a second DC is the sound option; Azure DNS is not a substitute.

## Not verified

Group Policy, Wazuh, Entra integration, budget email delivery, and system-state backup are not verified in this lab. The Security log pipeline ran on the live servers in [one drill](evidence/detection-drill-2026-12-25/); approved additions, a long Loki or Alertmanager outage and the DC01 rebuild were not tested there. [Known limits](../README.md#known-limits)
