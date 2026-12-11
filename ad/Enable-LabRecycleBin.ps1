#Requires -Version 5.1
<#
.SYNOPSIS
    Turns on the AD Recycle Bin so a deleted user comes back with its groups and attributes.
.DESCRIPTION
    Without it a deleted object keeps only a few attributes, and a full restore needs a backup and
    a reboot into Directory Services Restore Mode. It cannot be turned off again, so the script
    only ever enables it. Does nothing if it is already on.
.EXAMPLE
    .\ad\Enable-LabRecycleBin.ps1
#>
[CmdletBinding()]
param()

$ErrorActionPreference = "Stop"

$feature = Get-ADOptionalFeature -Identity "Recycle Bin Feature"
if (@($feature.EnabledScopes).Count -gt 0) {
    "Recycle Bin already enabled."
    return
}

$forest = (Get-ADForest).Name
Enable-ADOptionalFeature -Identity "Recycle Bin Feature" -Scope ForestOrConfigurationSet -Target $forest -Confirm:$false
"Recycle Bin enabled for $forest."
