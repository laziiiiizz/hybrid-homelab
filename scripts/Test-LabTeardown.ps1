#Requires -Version 7.0
<#
.SYNOPSIS
    Proves after terraform destroy that no lab resource is left to bill.
.DESCRIPTION
    Needs a signed-in Azure CLI and only reads. It asks Azure itself, because an empty state file does
    not show resources Terraform lost track of. Returns one row per check and fails if any check fails.
.EXAMPLE
    .\scripts\Test-LabTeardown.ps1 | Export-Csv teardown.csv
#>
[CmdletBinding()]
param(
    [string]$ResourceGroup = "rg-homelab-lab",
    [string]$ProjectTag = "hybrid-homelab",
    [string]$AzureDir = "$PSScriptRoot/../azure"
)

$ErrorActionPreference = "Stop"
function Invoke-Az {
    $out = az @args
    if ($LASTEXITCODE -ne 0) { throw "az $($args[0]) $($args[1]) failed (exit $LASTEXITCODE); teardown is not proven" }
    $out -join "`n"
}

$exists = (Invoke-Az group exists --name $ResourceGroup).Trim()
$tagged = @(Invoke-Az resource list --tag "project=$ProjectTag" --query "[].name" --output json | ConvertFrom-Json)
$stateFile = Join-Path $AzureDir "terraform.tfstate"
$state = if (Test-Path -LiteralPath $stateFile) { @((Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json).resources).Count } else { 0 }

$at = [DateTime]::UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
$rows = @(
    [pscustomobject]@{ At = $at; Check = "resource group gone"; Ok = $exists -eq "false"; Detail = "$ResourceGroup exists: $exists" }
    [pscustomobject]@{ At = $at; Check = "no tagged resource left"; Ok = $tagged.Count -eq 0; Detail = "$($tagged.Count) left $($tagged -join ', ')".Trim() }
    [pscustomobject]@{ At = $at; Check = "state file empty"; Ok = $state -eq 0; Detail = "$state resources in the state file" }
)
$rows
$failed = @($rows | Where-Object { -not $_.Ok })
if ($failed) { throw "still there: $($failed.Check -join '; ')" }
