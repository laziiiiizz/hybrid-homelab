#Requires -Version 7.0
<#
.SYNOPSIS
    HL-10: times a rebuild of DC01 from code and records the RTO for a DC01 loss.
.DESCRIPTION
    RTO is measured from the start of the DC01 destroy to the first moment all four membership
    checks pass after the rebuild and the HR sync. Without -Execute it only writes the plan of
    steps and touches nothing. -Execute destroys and rebuilds Azure resources and costs money:
    it needs a change approval reference (CHG-...), and it stops unless the plan replaces DC01
    with everything built on it and changes nothing else (for example LNX01).
    The rebuilt domain is new, so LNX01 has to join it again after the drill.
    The sync and the four checks are passed in as script blocks, because where they run
    (run-command, a jump host) is the operator's decision, not this script's.
.EXAMPLE
    .\scripts\Invoke-LabRebuildDrill.ps1                      # dry run, writes rto-drill.json
.EXAMPLE
    .\scripts\Invoke-LabRebuildDrill.ps1 -Execute -ChangeApproval "CHG-2027-02-03-01" `
        -SyncAction { ... } -MembershipCheck { param($Id) ... }
.EXAMPLE
    # One way to check: export a fresh snapshot (operator's method) to $snap\ad.csv next to
    # hr.csv and config.json, then let hl_iga decide (exit 0 = pass).
    -MembershipCheck { param($Id)
        $out = python -m hl_iga membership-check $Id $snap 2>&1
        @{ Passed = ($LASTEXITCODE -eq 0); Detail = ($out -join "; ") } }
#>
[CmdletBinding()]
param(
    [string]$AzureDir = "azure",
    [string]$OutFile = "rto-drill.json",
    [string]$DrillId = ("rto-" + [DateTime]::UtcNow.ToString("yyyyMMddTHHmmssZ")),
    [switch]$Execute,
    [string]$ChangeApproval,
    [ValidateSet("HR", "MidPoint")]
    [string]$PaymentGroupOwner = "HR",
    [scriptblock]$SyncAction,
    [scriptblock]$MembershipCheck,
    [ValidateRange(1, 480)]
    [int]$TimeoutMinutes = 120,
    [ValidateRange(5, 600)]
    [int]$PollSeconds = 60
)

$ErrorActionPreference = "Stop"

# DC01 and everything built on it, including the network's DNS setting
$DcResources = @(
    "azurerm_windows_virtual_machine.dc",
    "azurerm_virtual_machine_run_command.promote_dc",
    "time_sleep.dc_reboot",
    "azurerm_virtual_machine_run_command.dc_dns",
    "azurerm_virtual_network_dns_servers.lab",
    "azurerm_virtual_machine_run_command.account_policy",
    "azurerm_virtual_machine_run_command.audit_policy",
    "azurerm_virtual_machine_run_command.windows_exporter",
    "azurerm_virtual_machine_run_command.recycle_bin",
    "azurerm_virtual_machine_run_command.alloy",
    "azurerm_dev_test_global_vm_shutdown_schedule.dc"
)

$chdir = "-chdir=$AzureDir"

# The four checks: role groups follow the HR feed after a rebuild (C9 identity design).
$CheckIds = [ordered]@{
    M1 = "Linux-Admins holds exactly the active Systems Administrators"
    M2 = "Payments-Initiate holds exactly the expected clerks"
    M3 = "Payments-Approve holds exactly the expected approvers"
    M4 = "Every active employee is in exactly their GG-<Department> group"
}

$record = [ordered]@{
    schema              = "hl-rto-drill/1"
    drill_id            = $DrillId
    synthetic           = $false
    mode                = $(if ($Execute) { "execute" } else { "dry-run" })
    change_approval      = $ChangeApproval
    payment_group_owner = $PaymentGroupOwner
    clock               = [ordered]@{ source = "UTC on the host running this script"; offset_to_dc_s = $null }
    timeout_s           = $TimeoutMinutes * 60
    steps               = [System.Collections.Generic.List[object]]::new()
    checks              = [System.Collections.Generic.List[object]]::new()
    allowed_destroy     = $DcResources
    planned_destroy     = @()
    result              = "NOT_RUN"
}

function Get-UtcStamp { [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ") }

function Add-Step([string]$Name, [string]$Detail = "") {
    $record.steps.Add([ordered]@{ name = $Name; at = (Get-UtcStamp); ok = $true; detail = $Detail })
}

function Save-Record {
    $record | ConvertTo-Json -Depth 6 | Set-Content -Path $OutFile -Encoding utf8
}

function Invoke-Terraform([string[]]$Arguments) {
    $out = terraform $chdir @Arguments
    if ($LASTEXITCODE -ne 0) { throw "terraform $($Arguments[0]) failed (exit $LASTEXITCODE)" }
    $out
}

if (-not $Execute) {
    $record.planned_steps = @(
        "terraform plan -replace=<DC01 and everything built on it> (stop unless it replaces exactly those)",
        "terraform apply <saved plan>           # RTO clock starts; DC01 is destroyed, rebuilt, promotes itself, DNS, policies",
        "SyncAction                             # HR sync, e.g. ad/Sync-LabDirectory.ps1 -PaymentGroupOwner $PaymentGroupOwner",
        "MembershipCheck M1..M4 every $PollSeconds s, up to $TimeoutMinutes min   # RTO clock stops when all pass"
    )
    Save-Record
    "Dry run: wrote the drill plan to $OutFile. Nothing was changed."
    return
}

if ([string]::IsNullOrWhiteSpace($ChangeApproval) -or $ChangeApproval -notmatch '^CHG-') {
    throw "-Execute destroys and rebuilds DC01 and costs money: pass the change approval as -ChangeApproval 'CHG-...'"
}
if (-not $SyncAction -or -not $MembershipCheck) {
    throw "-Execute needs -SyncAction and -MembershipCheck; this script does not guess where they run"
}

$planDir = $null
try {
    # Plans can hold secrets: a random, owner-only folder, so no other user can read or pre-plant them
    $planDir = Join-Path ([IO.Path]::GetTempPath()) ([Guid]::NewGuid().ToString("N"))
    if ($IsWindows) {
        New-Item -ItemType Directory -Path $planDir | Out-Null  # user temp is already private to the user
    } else {
        [IO.Directory]::CreateDirectory($planDir, [IO.UnixFileMode]"UserRead, UserWrite, UserExecute") | Out-Null
    }
    Add-Step "drill_start"
    $rebuild = Join-Path $planDir "rebuild.tfplan"
    # A targeted destroy would take LNX01 down too; -replace keeps it
    $replace = $DcResources | ForEach-Object { "-replace=$_" }
    Invoke-Terraform (@("plan") + $replace + @("-out=$rebuild", "-no-color", "-input=false")) | Out-Null
    $json = (Invoke-Terraform @("show", "-json", $rebuild)) -join "`n" | ConvertFrom-Json
    $changes = @($json.resource_changes | Where-Object { ($_.change.actions -join ",") -notin "no-op", "read" })
    $replaced = @($changes | Where-Object { ($_.change.actions -join ",") -eq "delete,create" } | ForEach-Object { $_.address })
    $record.planned_destroy = @($changes | Where-Object { $_.change.actions -contains "delete" } | ForEach-Object { $_.address })
    $bad = @($changes | Where-Object { $_.address -notin $DcResources -or $_.address -notin $replaced } | ForEach-Object { "$($_.address) ($($_.change.actions -join ','))" })
    if ($bad.Count -gt 0) { throw "the rebuild plan would also change: $($bad -join ', '); stopping before any change" }
    $kept = @($DcResources | Where-Object { $_ -notin $replaced })
    if ($kept.Count -gt 0) { throw "the rebuild plan does not replace: $($kept -join ', '); is the lab up? Stopping before any change" }
    Add-Step "destroy_plan_checked" "$($replaced.Count) resources"

    Add-Step "destroy_start"
    Invoke-Terraform @("apply", "-auto-approve", "-input=false", "-no-color", $rebuild) | Out-Null
    Add-Step "apply_end"

    Add-Step "sync_start"
    & $SyncAction | Out-Null
    Add-Step "sync_end"

    $state = [ordered]@{}
    foreach ($id in $CheckIds.Keys) {
        $state[$id] = [ordered]@{ id = $id; name = $CheckIds[$id]; first_passed_at = $null; attempts = 0; passed = $false; last_detail = "" }
    }
    $deadline = [DateTime]::UtcNow.AddMinutes($TimeoutMinutes)
    $allPassed = $false
    while ($true) {
        foreach ($id in $CheckIds.Keys) {
            $s = $state[$id]
            $s.attempts++
            $r = & $MembershipCheck $id
            $s.passed = [bool]$r.Passed
            $s.last_detail = [string]$r.Detail
            if ($s.passed -and -not $s.first_passed_at) { $s.first_passed_at = Get-UtcStamp }
        }
        if (@($state.Values | Where-Object { -not $_.passed }).Count -eq 0) { $allPassed = $true; break }
        if ([DateTime]::UtcNow -ge $deadline) { break }
        Start-Sleep -Seconds $PollSeconds
    }
    foreach ($s in $state.Values) { $record.checks.Add($s) }
    if ($allPassed) {
        Add-Step "checks_passed"
        $record.result = "PASS"
    } else {
        Add-Step "checks_timeout"
        $record.result = "TIMEOUT"
    }
} catch {
    $record.steps.Add([ordered]@{ name = "failed"; at = (Get-UtcStamp); ok = $false; detail = $_.Exception.Message })
    $record.result = "FAIL"
    Save-Record
    throw
} finally {
    # Saved plans can hold generated secrets from state; never leave them behind.
    if ($planDir -and (Test-Path -LiteralPath $planDir)) { Remove-Item -LiteralPath $planDir -Recurse -Force }
}
Save-Record
"Drill $($record.result): record in $OutFile. Validate with: python -m hl_rto validate $OutFile"
