#Requires -Version 5.1
<#
.SYNOPSIS
    Promotes this server to the first domain controller of a new forest. Does nothing if it already is one.
.DESCRIPTION
    Built for Azure run-command, which passes parameters as plain strings: the safe-mode password arrives as a
    protected parameter and is converted to a SecureString here. The reboot is delayed so run-command can report back.
.EXAMPLE
    .\ad\Install-LabForest.ps1 -DomainName corp.lab -NetbiosName CORP -SafeModePassword $dsrm
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute("PSAvoidUsingPlainTextForPassword", "SafeModePassword",
    Justification = "Azure run-command can only pass strings; it is sent as a protected parameter")]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute("PSAvoidUsingConvertToSecureStringWithPlainText", "",
    Justification = "Converts the protected run-command parameter for Install-ADDSForest")]
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$DomainName,
    [Parameter(Mandatory)][string]$NetbiosName,
    [Parameter(Mandatory)][string]$SafeModePassword
)

$ErrorActionPreference = "Stop"

# DomainRole 4 and 5 are backup and primary domain controllers
if ((Get-CimInstance -ClassName Win32_ComputerSystem).DomainRole -ge 4) {
    "This server is already a domain controller; nothing to do."
    return
}

Install-WindowsFeature -Name AD-Domain-Services -IncludeManagementTools | Out-Null

$safeMode = ConvertTo-SecureString -String $SafeModePassword -AsPlainText -Force
Install-ADDSForest -DomainName $DomainName -DomainNetbiosName $NetbiosName -SafeModeAdministratorPassword $safeMode `
    -InstallDns -NoRebootOnCompletion -Force | Out-Null

shutdown.exe /r /t 30 /c "AD DS promotion" | Out-Null
"Forest $DomainName created; rebooting in 30 seconds."
