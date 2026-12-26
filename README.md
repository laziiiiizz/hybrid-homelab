# Hybrid Enterprise Homelab

When someone leaves a company, the first question an auditor asks is simple: did they lose access everywhere? With Windows and Linux servers that each keep their own local accounts, the honest answer is often "we think so". Somebody has to remember every server, and one forgotten account is a finding.

This repo builds a small company's servers the way a bank would want them: one directory that every server trusts, logins limited to the groups that need them, no server reachable from the internet except through one locked-down door, and the whole thing rebuilt from code so nothing depends on someone's memory.

It runs in Azure and is destroyed at the end of each session.

## What it does

- **Builds the network and servers from code.** Terraform creates a private network, a Windows Server 2025 domain controller and an Ubuntu 24.04 server in Azure.
- **Creates the domain by itself.** `ad/Install-LabForest.ps1` runs on the new server through Azure run-command and promotes it to the first domain controller of `corp.lab`. If it is already a domain controller, the script does nothing.
- **Joins Linux to the domain.** The Ansible role `ad_join` gives the Ubuntu server its full domain name so it registers in AD DNS, joins it with realmd and SSSD, then denies every domain login except `Domain Admins` and `Linux-Admins`. `Linux-Admins` also gets sudo, checked with `visudo` before the file is written.
- **Keeps the doors shut.** The domain controller has no public IP. The Linux server accepts SSH only from the admin's address range (a /29 or narrower, normally one /32) and only with a key. RDP is never opened to the internet; Terraform outputs an SSH tunnel command for it.
- **Protects the data at rest.** Both servers use encryption at host, Secure Boot and a virtual TPM.
- **Can't quietly run up a bill.** Both servers shut down every night at 22:00 Eastern, and a $20 monthly budget emails at 50% and 90% spent and when the forecast passes 100%. The budget lives in its own Terraform folder, so destroying the lab never removes its alarm.
- **Matches people to accounts.** `ad/Sync-LabDirectory.ps1` builds OUs, groups and accounts from the HR feed the [identity governance lab](https://github.com/laziiiiizz/identity-governance-lab) uses, so both labs share the same 50 fake people. Leavers are disabled and moved to `Corp/Disabled`, and accounts with no HR record are switched off. `-WhatIf` lists every change against the live directory without making any, so the list can be approved before the real run. The HR title `Systems Administrator` puts a person in `Linux-Admins`, so Linux login and sudo come and go with the job.
- **Sets the account rules in code.** `ad/Set-LabAccountPolicy.ps1` sets the domain password and lockout policy (14 characters, history 24, lock after 5 bad tries for 15 minutes) and changes only what differs. `ad/Set-LabAuditPolicy.ps1` turns on failed-Kerberos logging, which Windows Server 2025 leaves off; without it a lockout does not say which machine caused it.
- **Undoes a deleted account.** `ad/Enable-LabRecycleBin.ps1` turns on the AD Recycle Bin, so a user deleted by mistake comes back with its password and groups, with no backup and no reboot.
- **Watches the servers.** Prometheus runs on the Linux server and scrapes itself and the domain controller. `ad/Install-WindowsExporter.ps1` installs a pinned windows_exporter on the domain controller, checks its SHA256 first, and opens port 9182 only to the Linux server.
- **Collects the domain controller's Security log.** `ad/Install-Alloy.ps1` installs a pinned Grafana Alloy that sends selected security events to Loki on the Linux server. Loki alerts when the log goes quiet, and Alertmanager delivers alerts to a receiver on the same server. In a live drill on 2026-12-25, all 20 unapproved payment group changes raised an alert, with 95% of alerts within 20.3 seconds, and 21 approved removals raised none ([evidence and limits](docs/evidence/detection-drill-2026-12-25/)).

## Architecture

```mermaid
flowchart LR
    admin[Admin, /29 or narrower] -->|SSH key only| lnx[LNX01 Ubuntu<br/>Prometheus, SSSD]
    lnx -->|LDAP, Kerberos, DNS| dc[DC01 Windows Server<br/>AD DS, DNS, exporter<br/>no public IP]
    lnx -->|scrape :9182| dc
    dc -->|Alloy, Security log| loki[Loki on LNX01<br/>collection-loss rules] --> am[Alertmanager] --> rec[Alert receiver<br/>records only]
    corr[Identity lab correlator] -->|unapproved change| am
    loki --> corr
    hr[HR CSV] --> sync[Sync-LabDirectory.ps1] --> dc
    dc -->|Linux-Admins group| sudo[Linux login and sudo]
    budget[$20 budget, kept on destroy] -.-> azure[(Azure subscription)]
```

## How it flows

```
azure/guardrails  -> $20 budget with email alerts (applied once, kept)
azure             -> network, firewall rule, DC01 (no public IP), LNX01 (SSH from the admin range)
                  -> run-command on DC01: install AD DS, create corp.lab, reboot
                  -> run-command on DC01: wait until AD DNS answers, add the reverse zone and PTR
                  -> run-command on DC01: account policy, audit policy, windows_exporter, Recycle Bin
                  -> run-command on DC01: Alloy, which sends the Security log to LNX01
                  -> network DNS points at DC01, then LNX01 is built (same apply)
ansible ad_join   -> LNX01 joins corp.lab, only Domain Admins and Linux-Admins may log in
ansible site.yml  -> baseline, node_exporter, Prometheus, Loki, Alertmanager and the alert receiver on LNX01
end of session    -> terraform destroy (nightly shutdown is the safety net)
```

## Tests

CI runs all of these on every push.

- **Terraform.** 21 `terraform test` checks run against mocked Azure, so they need no account. They check that the domain controller has no public IP, that SSH from the admin address is the only way in from the internet, that only the domain controller can reach Loki, that SSH passwords are off, that the recovery password is only sent as a protected parameter, that the domain controller uses platform patching, that the policy and Recycle Bin scripts are the ones in `ad/`, that the domain controller's metrics port is open only to the Linux server, and that bad input such as a region outside the subscription policy or SSH open to `0.0.0.0/0` is rejected.
- **Build order.** CI reads the Terraform graph and fails unless the Linux server waits for DNS, DNS waits for the DNS check on the domain controller, and that check waits for promotion and the reboot. That order is what makes one apply enough. It also checks that the account policy, audit policy, exporter and Recycle Bin steps run one after another once DNS answers.
- **Static checks.** tflint with the Azure rules, and Checkov. The 3 Checkov skips carry their reason in the code: the domain controller is managed through run-command, the Linux server is the one jump host, and one domain controller is the only DNS server.
- **PowerShell.** Pester tests cover `Install-LabForest.ps1`, `Set-LabDns.ps1`, the directory sync, both policy scripts, the exporter install and the Recycle Bin script, and PSScriptAnalyzer must report nothing.
- **Alerts.** The alert rules (host down, disk over 85%, a stopped domain controller service) are tested with `promtool`, including the cases that must not fire.
- **Ansible.** ansible-lint must pass. The roles `baseline`, `node_exporter`, `prometheus` and `nginx_app` are applied twice to a clean Ubuntu container, and the test fails if the second run changes anything.

## What the drills found

I broke the live lab on purpose. Each drill found something the tests had passed, and each has a [postmortem](postmortems/). The times below were read off Prometheus by hand during each drill and written into the postmortem timelines; the raw exports were not kept, so they cannot be checked from this repo.

- **A lockout with no source.** Six bad passwords locked an account, but event 4740 had an empty caller and there were no 4771 events: Windows Server 2025 does not audit failed Kerberos logons by default. With the audit policy in code, the next lockout named the Linux server's address.
- **DNS stopped and nobody was told.** No alert covered a stopped domain controller service. Building one found two more faults: the rule matched a label the exporter does not use, and the exporter stopped at start while its installer reported success. In the repeat drill the alert was pending after 77 s, firing at 2 min 47 s, and cleared 51 s after DNS restarted.
- **A full disk that never alerted.** The Linux server had no DNS record, so Prometheus never scraped its disk. After the host name fix, the alert fired at 631 s (a 10-minute rule) and cleared within 30 s of cleanup.
- **A deleted user.** With the Recycle Bin on, the script brought the user back in 0.1 s with its groups, OU and enabled state.

## Payment group ownership

By default, HR titles control `Payments-Initiate` and `Payments-Approve`. In the integrated lab, set `PAYMENT_GROUP_OWNER=MidPoint` in the repo root `.env` on each sync host. That keeps the sync from adding back a revoked role or removing a manager-approved grant. The sync still creates the groups and manages accounts, departments and `Linux-Admins`. It disables leavers, but payment removal must be verified in midPoint and AD.

Follow the [handoff checklist](https://github.com/laziiiiizz/identity-governance-lab/blob/main/docs/runbooks/payment-groups.md) before switching. Preview the integrated mode with `-PaymentGroupOwner MidPoint -WhatIf`. The split was run live on 2026-12-14: in MidPoint mode the sync planned 0 changes three times while midPoint removed a revoked approver from `Payments-Approve`, and the group stayed that way ([proof](https://github.com/laziiiiizz/identity-governance-lab/tree/main/evidence/ad-proof)).

## Known limits

- The domain controller is the network's only DNS server, so if it is down, the Linux server can't resolve anything. Azure DNS as a second server would answer AD lookups wrongly, and a second domain controller doubles the Windows cost.
- Azure sometimes has no capacity for a size (`AllocationFailed`). The Intel sizes `Standard_B2ls_v2` and `Standard_B2ts_v2` are allowed as a fallback: `terraform apply -var dc_size=Standard_B2ls_v2 -var linux_size=Standard_B2ts_v2`.
- Terraform state stays on the admin's machine and holds the generated passwords. It is git-ignored.
- One region (`swedencentral`), one domain controller.
- Alerts go to a receiver on the Linux server that only records them. [Email](#email-alerts) is optional; CI sends one alert to a fake mail server. If the Linux server is down, no alert is sent.
- While Loki is down, Alloy on the domain controller holds unsent events in memory. If Alloy or the server restarts before Loki is back, it skips those events. `ad/Reset-AlloyBookmark.ps1` makes it read them again from the domain controller's own log. Someone has to run it, and Loki refuses events more than an hour older than the newest it has.
- There is no system-state backup. The Recycle Bin brings back deleted objects, but not a damaged directory database; restoring that needs a backup and a reboot into Directory Services Restore Mode, which needs console access the lab does not have.
- Group Policy and Wazuh are not built on Azure yet.
- There is no link to Entra ID. The lab's subscription comes with a school tenant where this account cannot open Entra or register apps, and Entra Cloud Sync needs a tenant where you are Hybrid Identity Administrator. Azure Arc is skipped because Microsoft does not support it on Azure VMs; its test-only workaround turns off the VM guest agent, which the run-command build depends on.

## Run it

You need the Azure CLI, Terraform and an SSH key.

```powershell
az login
cd azure
copy terraform.tfvars.example terraform.tfvars   # fill in subscription ID, your IP as /32, your public key

# Once: the budget
terraform -chdir=guardrails init
terraform -chdir=guardrails apply   # also needs alert_email in guardrails/terraform.tfvars

# Each session
terraform init
terraform apply                       # DC01 promotes itself, then DNS and LNX01 follow
terraform output -raw dc_admin_password   # needed for the join below

terraform destroy                     # end of session
```

Copy the `ansible` and `monitoring` folders side by side to LNX01. In a shell there, join the domain and install everything:

```bash
cd ansible
read -rs AD_JOIN_PASSWORD && export AD_JOIN_PASSWORD
ansible-playbook -i localhost, -c local -e ad_join_hosts=localhost ad_join.yml
ansible-playbook -i inventory.ini -c local site.yml
```

### Email alerts

Off by default. Use an account that allows SMTP with an app password. Keep the settings outside the repo, for example in `~/email.yml` on LNX01:

```yaml
alertmanager_email_to: you@example.com
alertmanager_email_from: lab@example.com
alertmanager_smtp_host: smtp.example.com:587
```

```bash
read -rs HL_SMTP_PASSWORD && export HL_SMTP_PASSWORD
ansible-playbook -i inventory.ini -c local -e @~/email.yml site.yml
```

An alert that stays on is mailed again every hour. Running the playbook without the settings turns email off and deletes the saved password.

Tests that need no Azure account:

```powershell
terraform -chdir=azure test
pwsh -c "Invoke-Pester tests"         # Pester 6.3.0

docker run --rm -v "${PWD}/monitoring:/m:ro" -w /m/tests --entrypoint promtool prom/prometheus:v3.16.0 test rules alert.rules.test.yml

docker run --rm -v "${PWD}:/repo:ro" ubuntu:24.04 bash -c `
  "apt-get update -qq && apt-get install -y -qq python3-venv sudo && python3 -m venv /v && /v/bin/pip install -q ansible-core==2.21.7 && PATH=/v/bin:`$PATH bash /repo/tests/ansible/converge.sh"
```

## What's where

| Folder | Contents |
|---|---|
| `azure/` | Terraform for the network, DC01, LNX01, nightly shutdown, and its tests |
| `azure/guardrails/` | The monthly budget, kept separate so it survives a destroy |
| `ad/` | Forest creation, the HR-driven directory sync, account and audit policy, the DC metrics exporter, the Recycle Bin |
| `ansible/` | Inventory, playbooks and roles, including `ad_join` |
| `monitoring/` | Prometheus config and alert rules with their tests |
| `labtools/` | [Python tools](labtools/README.md): offline log pipeline replay, detection drill scoring, evidence bundles and the rebuild timer |
| `docs/` | [Systems engineering](docs/systems-engineering.md): requirements traced to design and tests, and a trade study. [Detection contract](docs/detection-contract.md): what the correlator reads and sends. [Detection requirements](docs/requirements.md): HL-01 to HL-10 with their tests. `evidence/`: the live detection drill |
| `runbooks/` | Step-by-step fixes for each alert, a locked-out user and a deleted user, and [how to run one live session](runbooks/lab-session.md) |
| `postmortems/` | What happened in each failure drill on the live lab and what changed because of it |
| `scripts/` | Session preflight with a cost cap, teardown check, DC01 rebuild drill, ISO download and hash check |
| `tests/` | Pester tests and the Ansible idempotence check |
| `.github/workflows/` | CI for the Terraform, PowerShell, alert and Ansible checks |

## What it costs

About $0.06 an hour while both servers run (Windows `Standard_B2als_v2` at $0.048 and Linux `Standard_B2ats_v2` at $0.0097, `swedencentral` retail prices, December 2026), plus a little for disks and the public IP. Between sessions nothing runs, and the budget is free.

All users and data in this lab are fake.

Licensed under the [MIT License](LICENSE).
