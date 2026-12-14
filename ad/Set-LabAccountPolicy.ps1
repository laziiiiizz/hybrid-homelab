#Requires -Version 5.1
<#
.SYNOPSIS
    Sets the domain's password and lockout policy, changing only the settings that differ.
.DESCRIPTION
    Lockout stops password guessing; the DC logs event 4740 for the lock, and Set-LabAuditPolicy.ps1
    adds 4771 with the source address, which the user-locked-out runbook follows. 14 is the longest
    minimum length AD enforces by default.
.EXAMPLE
    .\ad\Set-LabAccountPolicy.ps1
#>
[CmdletBinding()]
param(
    [ValidateRange(8, 14)][int]$MinLength = 14,
    [ValidateRange(1, 24)][int]$History = 24,
    [ValidateRange(3, 50)][int]$LockoutThreshold = 5,
    [ValidateRange(5, 1440)][int]$LockoutMinutes = 15
)

$ErrorActionPreference = "Stop"

$wanted = [ordered]@{
    ComplexityEnabled           = $true
    LockoutDuration             = [timespan]::FromMinutes($LockoutMinutes)
    LockoutObservationWindow    = [timespan]::FromMinutes($LockoutMinutes)
    LockoutThreshold            = $LockoutThreshold
    MinPasswordLength           = $MinLength
    PasswordHistoryCount        = $History
    ReversibleEncryptionEnabled = $false
}

$current = Get-ADDefaultDomainPasswordPolicy
$changes = @{}
foreach ($name in $wanted.Keys) {
    if ($current.$name -ne $wanted[$name]) { $changes[$name] = $wanted[$name] }
}

if ($changes.Count -eq 0) {
    "Account policy already matches."
    return
}
Set-ADDefaultDomainPasswordPolicy -Identity $current.DistinguishedName @changes
"Changed: " + (($changes.Keys | Sort-Object) -join ", ")
