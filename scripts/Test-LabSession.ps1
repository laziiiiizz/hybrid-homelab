#Requires -Version 7.0
<#
.SYNOPSIS
    Checks, before a lab session, that the machine is ready and the worst-case cost stays under the cap.
.DESCRIPTION
    Works offline: it does not sign in, call Azure or change anything. Give it today's prices, taken from
    the Azure price list. The worst case assumes the destroy is forgotten: both servers run until
    the automatic shutdown, then disks and the public IP are billed for one more day.
    It returns one row per check and fails if any check fails.
.PARAMETER VmHourlyUsd
    Price per hour of both servers together.
.PARAMETER IdleHourlyUsd
    Price per hour of what a stopped lab still costs: disks and the public IP.
.EXAMPLE
    .\scripts\Test-LabSession.ps1 -VmHourlyUsd 0.058 -IdleHourlyUsd 0.02 -SessionHours 3
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateRange(0.001, 10)][double]$VmHourlyUsd,
    [Parameter(Mandatory)][ValidateRange(0.001, 10)][double]$IdleHourlyUsd,
    [Parameter(Mandatory)][ValidateRange(0.5, 12)][double]$SessionHours,
    [ValidateRange(0.5, 100)][double]$CapUsd = 5,
    [string]$AzureDir = "$PSScriptRoot/../azure",
    [string]$SshKey = "~/.ssh/id_ed25519_azurelab",
    [datetimeoffset]$Now = [datetimeoffset]::UtcNow
)

$ErrorActionPreference = "Stop"
$rows = [Collections.Generic.List[object]]::new()
function Add-Check([string]$Check, [bool]$Ok, [string]$Detail) {
    $rows.Add([pscustomobject]@{ Check = $Check; Ok = $Ok; Detail = $Detail })
}
function Get-Setting([string]$Name, [string]$Default) {
    if ($settings -match "(?m)^\s*$Name\s*=\s*`"([^`"]*)`"") { $Matches[1] } else { $Default }
}

foreach ($tool in "terraform", "az", "ssh") {
    $found = Get-Command $tool -ErrorAction SilentlyContinue
    Add-Check "$tool installed" ([bool]$found) $(if ($found) { "found" } else { "not on PATH" })
}
Add-Check "SSH key" (Test-Path $SshKey) $SshKey

$varFile = Join-Path $AzureDir "terraform.tfvars"
$settings = if (Test-Path -LiteralPath $varFile) { Get-Content -LiteralPath $varFile -Raw } else { "" }
$placeholder = $settings -match "00000000-0000-0000-0000-000000000000|203\.0\.113\.|AAAA\.\.\."
Add-Check "terraform.tfvars filled in" ($settings -and -not $placeholder) $(
    if (-not $settings) { "missing" } elseif ($placeholder) { "still holds example values" } else { "no example values left" })

# A state that still lists resources means an earlier session was not cleaned up
$stateFile = Join-Path $AzureDir "terraform.tfstate"
$left = if (Test-Path -LiteralPath $stateFile) { @((Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json).resources).Count } else { 0 }
Add-Check "no lab left from last time" ($left -eq 0) "$left resources in the state file"

$zone = [TimeZoneInfo]::FindSystemTimeZoneById((Get-Setting "shutdown_timezone" "Eastern Standard Time"))
$time = Get-Setting "shutdown_time" "2200"
$local = [TimeZoneInfo]::ConvertTime($Now, $zone)
$stop = $local.Date.AddHours([int]$time.Substring(0, 2)).AddMinutes([int]$time.Substring(2, 2))
if ($stop -le $local.DateTime) { $stop = $stop.AddDays(1) }
$hoursToStop = ($stop - $local.DateTime).TotalHours
Add-Check "session ends before the automatic shutdown" ($SessionHours -le $hoursToStop) ("shutdown in {0:0.0} h" -f $hoursToStop)

$expected = $SessionHours * ($VmHourlyUsd + $IdleHourlyUsd)
$worst = $hoursToStop * ($VmHourlyUsd + $IdleHourlyUsd) + 24 * $IdleHourlyUsd
Add-Check "worst-case cost under the cap" ($worst -le $CapUsd) (
    [string]::Format([cultureinfo]::InvariantCulture, "expected {0:0.00}, worst case {1:0.00}, cap {2:0.00} USD", $expected, $worst, $CapUsd))

$rows
$failed = @($rows | Where-Object { -not $_.Ok })
if ($failed) { throw "not ready: $($failed.Check -join '; ')" }
