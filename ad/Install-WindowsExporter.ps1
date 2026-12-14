#Requires -Version 5.1
<#
.SYNOPSIS
    Installs a pinned windows_exporter on the domain controller so Prometheus can see its services and disks.
.DESCRIPTION
    The installer is checked against its published SHA256 before it runs, and port 9182 is opened
    only to the monitoring server. Does nothing if the exporter already runs.
.EXAMPLE
    .\ad\Install-WindowsExporter.ps1 -AllowFrom 10.20.1.20
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^\d{1,3}(\.\d{1,3}){3}$')][string]$AllowFrom,
    [string]$Version = "0.32.2",
    [ValidatePattern('^[0-9a-fA-F]{64}$')][string]$Sha256 = "03978be4ba62fcc3577e8c30e7dedc6f97fdae0dc2d65cd09aba5b1db8b26719",
    [ValidateRange(0, 300)][int]$StartTimeoutSeconds = 60
)

$ErrorActionPreference = "Stop"

$service = Get-Service -Name windows_exporter -ErrorAction SilentlyContinue
if ($service -and $service.Status -eq "Running") {
    "windows_exporter is already running."
    return
}
# Reinstalling the same version would not change its settings, so a stopped install needs a person
if ($service) { throw "windows_exporter is installed but $($service.Status); see its errors in the Application log." }

$name = "windows_exporter-$Version-amd64.msi"
$msi = Join-Path ([IO.Path]::GetTempPath()) $name
Invoke-WebRequest -Uri "https://github.com/prometheus-community/windows_exporter/releases/download/v$Version/$name" -OutFile $msi -UseBasicParsing

$actual = (Get-FileHash -Path $msi -Algorithm SHA256).Hash
if ($actual -ne $Sha256) {
    Remove-Item -Path $msi -Force
    throw "SHA256 of $name is $actual, expected $Sha256; not installing."
}

# Collector names must exist in this version: an unknown one stops the service at start
$arguments = "/i `"$msi`" /qn ENABLED_COLLECTORS=cpu,logical_disk,memory,net,os,service,system ADDLOCAL=FirewallException REMOTE_ADDR=$AllowFrom"
$install = Start-Process -FilePath "msiexec.exe" -ArgumentList $arguments -Wait -PassThru
Remove-Item -Path $msi -Force
if ($install.ExitCode -ne 0) { throw "msiexec failed with exit code $($install.ExitCode)" }

# msiexec succeeds even when the service exits at once, so check that it really runs
$deadline = (Get-Date).AddSeconds($StartTimeoutSeconds)
do {
    $service = Get-Service -Name windows_exporter -ErrorAction SilentlyContinue
    if ($service -and $service.Status -eq "Running") { break }
    if ((Get-Date) -ge $deadline) { throw "windows_exporter did not start within $StartTimeoutSeconds s; see the Application log." }
    Start-Sleep -Seconds 2
} while ($true)

"Installed windows_exporter $Version; port 9182 open to $AllowFrom."
