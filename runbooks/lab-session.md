# Runbook: one live lab session

Run live on 2026-12-25, except the DC01 rebuild drill. One session costs at most $5.
The person who owns the subscription is present the whole time, signs in and approves the plan.

## What it costs
Pay-as-you-go prices for `swedencentral` from the Azure retail prices API, read 2026-12-24. Look them up again on the day.

| Item | USD per hour |
|---|---|
| DC01, Windows `Standard_B2als_v2` | 0.0481 |
| LNX01, Linux `Standard_B2als_v2` (4 GiB, for Loki and Alertmanager) | 0.0389 |
| Two 32 GB standard disks and one public IP | 0.0092 |

Four hours cost about $0.40. If the destroy is forgotten, both servers stop at 22:00 Eastern, and the
worst case for one full day plus one idle day is about $2.55. Disk operations and traffic are not included.

## Before
1. An SSH key at `~/.ssh/id_ed25519_azurelab`, and `azure/terraform.tfvars` filled in from the example.
2. The budget in `azure/guardrails` exists.
3. The identity governance lab is checked out next to this repo, and its midPoint starts in Docker.
4. `terraform -chdir=azure test` passes.
5. Run the check. It works offline, and any failed row means the session does not start:
   `./scripts/Test-LabSession.ps1 -VmHourlyUsd 0.087 -IdleHourlyUsd 0.0092 -SessionHours 4`
6. Write down the stop time: at that time go to **End**, finished or not.

## Stop conditions
Go straight to **End** when any of these is true:
- The stop time is reached, or the operator has to leave.
- The plan wants to change or destroy something, or creates anything outside `rg-homelab-lab`.
- The build fails twice, or is not finished after 60 minutes.
- The cost check no longer fits under $5.
- A password, key or subscription ID shows up in a log or an evidence file.

## Build (about 60 minutes)
1. `az login`, then `terraform -chdir=azure plan -var linux_size=Standard_B2als_v2 '-out=session.tfplan'`.
   Read it: it should only create resources.
2. `terraform -chdir=azure apply 'session.tfplan'`.
3. Join LNX01 to the domain and run `site.yml`, as in the README.
4. Check the log pipeline: `Get-Service Alloy` on DC01 says Running, and Loki on LNX01 returns events.
5. Connect midPoint to the domain with the identity lab's
   [handoff checklist](https://github.com/laziiiiizz/identity-governance-lab/blob/main/docs/runbooks/payment-groups.md).
   Export `sids.csv` on DC01 and check the audit export, as in that lab's README. If approved changes come out as `UNMATCHED_SERVICE_ACCOUNT`, save the raw export and stop the detection drill.

If the build fails on `AllocationFailed`, use the fallback sizes in the README once. That Linux size has only 1 GiB of memory; note it with the results.

## Drills
Note the UTC start and end of each drill. Stop a drill that runs past its time and record it as not finished.

| Drill | Time | Passes when |
|---|---|---|
| 1. Detection: approved and unapproved changes to the payment groups | 80 min | The score meets its acceptance limits |
| 2. Recovery: stop Alloy on DC01, wait for the alert, start it again | 15 min | The alert fires 5 to 7 minutes after the stop, then resolves, and no event is missing from Loki |
| 3. DC01 rebuild (`Invoke-LabRebuildDrill.ps1`), only with separate approval | 120 min | All four membership checks pass |

Run drill 3 last. LNX01 keeps running, but the rebuilt domain is new: LNX01 and midPoint have to be connected to it again.

For drill 1, keep `changes.csv` with the columns `change_id,kind,action,group,member`. `kind` is `authorized` or
`unauthorized`, `action` is `add` or `remove`. Write each row before making the change. Approved changes go through a
midPoint review, which can only remove access, so list them all as `remove` and give those members the role before
the drill window starts. The others are made by hand on DC01. Use different members for the two kinds. The goal is 20 of each;
with fewer, publish the smaller number. Keep the correlator running through both drills.

## Measurements to keep
| Measurement | Source | Limit |
|---|---|---|
| Missed unapproved changes, false alerts | `hl_drill score` | 0 and 0 |
| Detection delay, clock-corrected | `hl_drill score` | p95 under 300 s |
| Time to notice lost collection | `hl_drill score` | 300 to 420 s |
| Time from starting Alloy to the resolved alert | receiver log | none set, record it |
| Events missing from Loki | evidence `report.md` | 0, or explained |
| LNX01 memory with everything running | `free -m` | none set, record it |
| Build time and cost | notes, portal the next day | $5 |

## Evidence, before anything is destroyed
1. On DC01: `Export-LabSecurityLog.ps1` for the drill window, starting after the build. Copy the file to LNX01.
2. On LNX01, which can reach DC01's clock: `python3 -m hl_evidence collect ... --clock-peer <DC01 address> --dc-log security.xml`,
   then `python3 -m hl_evidence verify <bundle>`. Copy the bundle to the admin's machine.
3. `python -m hl_drill record --drill-id <id> --changes changes.csv --sids sids.csv --dc-log security.xml --collection-stop <UTC time> --out drill-record.json`
4. `python -m hl_drill score --live --record drill-record.json --deliveries <bundle>/inputs/webhook-received.jsonl --evidence-bundle <bundle>`
5. Read `report.md` and the score. A failed drill is kept as a result, not repeated until it passes.

## End
1. `terraform -chdir=azure destroy`. Leave `azure/guardrails` alone: the budget alarm stays.
2. `./scripts/Test-LabTeardown.ps1 | Export-Csv teardown.csv`. It asks Azure itself whether anything is left, and it must pass.
3. Delete `azure/session.tfplan`; it holds generated passwords.
4. The next day, check the cost in the portal and record it with the evidence.

If the destroy fails, run it again. If it still fails, delete the resource group `rg-homelab-lab` in the
portal and run the teardown check. The nightly shutdown stops the servers, but disks and the public IP keep billing.
