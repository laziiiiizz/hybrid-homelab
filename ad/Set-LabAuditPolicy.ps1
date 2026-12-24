#Requires -Version 5.1
<#
.SYNOPSIS
    Audits the logon events the lockout runbook needs, changing only subcategories that differ.
.DESCRIPTION
    A Kerberos lockout's 4740 event has no caller computer; the 4771 failure event carries the
    client address, and Windows Server does not log it by default. Security Group Management
    logs member added and removed (4728/4729, 4732/4733, 4756/4757) for the detection stack.
.EXAMPLE
    .\ad\Set-LabAuditPolicy.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"

$subcategories = @(
    "Kerberos Authentication Service",
    "Credential Validation",
    "User Account Management",
    "Security Group Management"
)

$changed = @()
foreach ($name in $subcategories) {
    $setting = (auditpol /get /subcategory:"$name" /r | ConvertFrom-Csv).'Inclusion Setting'
    if ($setting -eq "Success and Failure") { continue }
    auditpol /set /subcategory:"$name" /success:enable /failure:enable | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "auditpol could not set '$name' (exit $LASTEXITCODE)" }
    $changed += $name
}

if ($changed.Count -eq 0) {
    "Audit policy already matches."
    return
}
"Changed: " + ($changed -join ", ")
