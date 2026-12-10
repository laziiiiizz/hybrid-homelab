#Requires -Version 5.1
<#
.SYNOPSIS
    Waits until the new domain controller serves AD DNS, then adds the reverse zone and the DC's PTR record.
.DESCRIPTION
    Runs after promotion, so it also acts as the readiness gate before the network's DNS is switched to the DC.
    Without the PTR, Azure's reverse DNS names the DC *.internal.cloudapp.net, which Kerberos rejects.
    Safe to run again: existing zones and records are left alone.
.EXAMPLE
    .\ad\Set-LabDns.ps1 -DomainName corp.lab -DcHostName dc01 -DcIp 10.20.1.10
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$DomainName,
    [Parameter(Mandatory)][string]$DcHostName,
    [Parameter(Mandatory)][ValidatePattern('^\d{1,3}(\.\d{1,3}){3}$')][string]$DcIp,
    [ValidateRange(1, 3600)][int]$TimeoutSeconds = 1200,
    [ValidateRange(0, 300)][int]$PollSeconds = 15
)

$ErrorActionPreference = "Stop"

$deadline = (Get-Date).AddSeconds($TimeoutSeconds)
$srv = "_ldap._tcp.dc._msdcs.$DomainName"
while ($true) {
    try {
        Resolve-DnsName -Name $srv -Type SRV -Server 127.0.0.1 -DnsOnly | Out-Null
        break
    }
    catch {
        if ((Get-Date) -ge $deadline) {
            throw "AD DNS not ready after $TimeoutSeconds seconds: $srv does not resolve."
        }
        Start-Sleep -Seconds $PollSeconds
    }
}

# The lab subnet is a /24, so the zone covers the first three octets
$octets = $DcIp.Split(".")
$zone = "$($octets[2]).$($octets[1]).$($octets[0]).in-addr.arpa"

if (-not (Get-DnsServerZone -Name $zone -ErrorAction SilentlyContinue)) {
    Add-DnsServerPrimaryZone -NetworkId "$($octets[0..2] -join '.').0/24" -ReplicationScope Forest
    "Created reverse zone $zone."
}

if (-not (Get-DnsServerResourceRecord -ZoneName $zone -Name $octets[3] -RRType Ptr -ErrorAction SilentlyContinue)) {
    Add-DnsServerResourceRecordPtr -ZoneName $zone -Name $octets[3] -PtrDomainName "$DcHostName.$DomainName."
    "Added PTR $DcIp -> $DcHostName.$DomainName."
}

"Reverse DNS for $DcIp is in $zone."
