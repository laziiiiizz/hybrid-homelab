#Requires -Version 5.1
<#
.SYNOPSIS
    Makes Active Directory match the HR feed: OUs, groups, accounts, leavers and managers.
.EXAMPLE
    .\ad\Sync-LabDirectory.ps1 -HrFile ..\Identity-Governance-Lab\hr\employees.csv -PlanOnly
.EXAMPLE
    .\ad\Sync-LabDirectory.ps1 -HrFile ..\Identity-Governance-Lab\hr\employees.csv -WhatIf
.EXAMPLE
    .\ad\Sync-LabDirectory.ps1 -HrFile ..\Identity-Governance-Lab\hr\employees.csv
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$HrFile,
    [securestring]$InitialPassword,
    [ValidateSet("HR", "MidPoint")][string]$PaymentGroupOwner,
    [switch]$PlanOnly
)

$ErrorActionPreference = "Stop"
Import-Module "$PSScriptRoot/LabDirectory.psm1" -Force
$root = Split-Path $PSScriptRoot -Parent

$settings = @{}
$envFile = Join-Path $root ".env"
if (Test-Path $envFile) {
    foreach ($line in Get-Content $envFile) {
        if ($line -match '^\s*([A-Z_]+)=(.*)$') { $settings[$Matches[1]] = $Matches[2] }
    }
}
$domain = if ($settings.LAB_DOMAIN) { $settings.LAB_DOMAIN } else { "corp.lab" }
$domainDn = ($domain.Split(".") | ForEach-Object { "DC=$_" }) -join ","

if (-not $PaymentGroupOwner) {
    $PaymentGroupOwner = if ($settings.PAYMENT_GROUP_OWNER) { $settings.PAYMENT_GROUP_OWNER } else { "HR" }
}
if ($settings.PAYMENT_GROUP_OWNER -eq "MidPoint" -and $PaymentGroupOwner -ne "MidPoint") {
    throw "Payment groups belong to midPoint. Check PAYMENT_GROUP_OWNER before switching back."
}

$employees = @(Import-Csv $HrFile)
if ($PlanOnly) {
    # No AD needed: shows what a first run against an empty domain would do
    $state = @{ Ous = @(); Groups = @(); Users = @{} }
} else {
    Import-Module ActiveDirectory
    $state = Get-LabDirectoryState -DomainDn $domainDn
}

$plan = Get-LabDirectoryPlan -Employees $employees -Users $state.Users -Ous $state.Ous -Groups $state.Groups `
    -PaymentGroupOwner $PaymentGroupOwner
$plan | Group-Object Action | Sort-Object Name | ForEach-Object { "{0,-13} {1}" -f $_.Name, $_.Count }
if ($PlanOnly -or $plan.Count -eq 0) { return }

# Each change on its own line, so a reviewer can approve the exact list before the real run
if ($WhatIfPreference) {
    foreach ($step in $plan) {
        $d = $step.Detail
        $to = if ($d.Ou) { $d.Ou } elseif ($d.Group) { $d.Group } elseif ($d.ContainsKey("Manager")) { "$($d.Manager)" }
        $line = "{0,-13} {1}" -f $step.Action, $step.Target
        if ($to) { $line += " -> $to" }
        if ($d.Reason) { $line += " ($($d.Reason))" }
        $line
    }
}
if (-not $PSCmdlet.ShouldProcess($domain, "apply $($plan.Count) changes")) { return }

# Asked for at run time so the password never sits in a file
if (-not $InitialPassword) { $InitialPassword = Read-Host "Initial password for new accounts" -AsSecureString }
Invoke-LabDirectoryPlan -Plan $plan -DomainDn $domainDn -UpnSuffix $domain -InitialPassword $InitialPassword
Write-Output "applied $($plan.Count) changes to $domain"
