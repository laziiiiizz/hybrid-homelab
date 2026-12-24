# Identity governance checks

Validators for the directory as built. They read exports and
report; they never change AD. Synthetic fixtures only so far. Tool: `python -m hl_iga`.

## Checks
| ID | Rule | Fires when | Severity |
|---|---|---|---|
| LC-01 | Joiner: every active HR person has one enabled account | no account, two accounts, or account disabled | high |
| LC-02 | Mover: account in `Corp/Users/<Department>` with exactly `GG-<Department>` | wrong OU or wrong department groups | medium |
| LC-03 | Leaver: disabled, in `Corp/Disabled`, managed groups stripped, other groups kept | enabled (critical), wrong OU, managed group kept | critical / high / medium |
| LC-04 | `Corp/Users` account with no HR record is switched off; service accounts elsewhere left alone | enabled orphan under `Corp/Users` | high |
| LC-05 | Managers set from HR | manager is not the HR manager's account | medium |
| PA-01 | `Linux-Admins` (Linux login + sudo) = active Systems Administrators | extra member (critical), missing member (medium) | critical / medium |
| PA-02 | Payment groups: HR mode follows titles; MidPoint mode only bans inactive or unknown holders | extra or inactive holder | critical / medium |
| PA-03 | Clerk and approver kept apart | anyone in both payment groups | critical |
| PA-04 | Built-in admin groups hold only allow-listed admin accounts | a person's daily account or an unlisted account in Domain Admins, Administrators, Account Operators and the like | critical |
| PA-05 | A disabled account keeps no privileged or role group | disabled account still holds one | high |
| RV-01 | Review decisions carried out | REVOKE still present (critical), KEEP removed, decision on a non-member, conflicting decisions | critical / high |
| RV-02 | MidPoint mode: repeat syncs leave payment memberships alone | a repeat snapshot re-adds (critical) or removes a payment membership | critical / high |
| M1-M4 | Rebuild checks (proposed) | M1 Linux-Admins, M2 Payments-Initiate, M3 Payments-Approve, M4 department groups | - |

Admin tiering and a service-account inventory do not exist yet; PA-04's allow list in
`config.json` stands in for them and is a proposed convention.

## Inputs
`hr.csv`, `ad.csv` (or `ad-before.csv`, `ad-after.csv`, `ad-repeat*.csv`), `decisions.csv`,
`config.json`, optional `columns.json`. Column names are PROVISIONAL until the IGA ad-proof headers
arrive; `columns.json` maps them without code changes:

```json
{"hr": {"employee_id": "EmployeeID"}, "ad": {"groups": "MemberOf"}, "decisions": {"decision": "Decision"}}
```

Defaults: HR `EmployeeID, Name, Department, Title, Status (Active|Terminated), ManagerID`;
AD `SamAccountName, EmployeeID, Enabled, DistinguishedName, Manager (account name), MemberOf (group names, ";")`;
decisions `Member, Group, Decision (KEEP|REVOKE)`.

`adproof-verify` checks a folder in the ad-proof layout: every listed file present and
`SHA256SUMS` intact (text or binary mode lines). It does not read file contents yet.

## Added in v0.4.0
| Command | What it does |
|---|---|
| `hl_iga plan DIR` | Reference model of the HR-driven sync: the steps (create, enable, move, add/remove group, disable, set manager) that would bring the directory in line with HR. An oracle for `Get-LabDirectoryPlan`, not a replacement. |
| `hl_iga campaign DIR --id ID --security-reviewer NAME --out items.csv` | Access certification items: manager reviews role and payment memberships, the security reviewer gets built-in admin groups, no self-review, separation-of-duties items flagged. Spreadsheet-safe CSV. |

Proven by tests on seeded random directories (40 people each): the plan converges in one round,
running it twice changes nothing, a sync that stops after any step and runs again ends in the same
state, and the result passes every LC and PA check. In MidPoint mode the model leaves payment groups
alone, and the checks then still report leavers who hold them (IG-REC-003).

The finding format of `hl_iga check --json` is unchanged from v0.3.0: a list of
`{"check", "subject", "severity", "detail"}` objects. Other tools may rely on it.

## Added in v0.6.0: restore checks (runbook restore-deleted-user)
`hl_iga restore-check DIR --sam E1001` reads `ad-before.csv` (before the deletion), `ad-after.csv`
(after `Restore-ADObject`), and if present `ad-deleted.csv` (while deleted) and `hr.csv`.

| Check | Fires when |
|---|---|
| RS-01 | the account is missing after the restore, or was not in the before snapshot |
| RS-02 | enabled state, OU, EmployeeID or Manager differ from before |
| RS-03 | a group is missing (high) or a group was added (critical) |
| RS-04 | any other account appeared, disappeared or changed between the snapshots |
| RS-05 | the deleted snapshot still lists the account, so no deletion is evidenced |
| RS-06 | HR says the person left; the runbook says ask HR instead of restoring |

Same finding format as `hl_iga check --json`. Exit 0 with no findings, 1 with findings, 2 on bad input.
