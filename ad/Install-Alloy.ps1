#Requires -Version 5.1
<#
.SYNOPSIS
    Installs a pinned Grafana Alloy on the domain controller to send its Security log to Loki.
.DESCRIPTION
    The installer is checked against its published SHA256 before it runs. The config arrives as
    Base64 because run-command copies only this script to the server. On a server that already has
    Alloy, the script updates the config and restarts the service only when something changed.
.EXAMPLE
    .\ad\Install-Alloy.ps1 -LokiAddress 10.20.1.20 -ConfigBase64 $config -PipelineBase64 $pipeline
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^\d{1,3}(\.\d{1,3}){3}$')][string]$LokiAddress,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$ConfigBase64,
    [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$PipelineBase64,
    [string]$Version = "1.23.0",
    [ValidatePattern('^[0-9a-fA-F]{64}$')][string]$Sha256 = "c78281a548650affd91774337bb86be8090a554bd2fe8cd48b2fbd755d073bc8",
    # Under Program Files only administrators can change what a SYSTEM service runs
    [string]$ConfigDir = "$env:ProgramFiles\HomelabAlloy",
    [ValidateRange(0, 300)][int]$StartTimeoutSeconds = 60
)

$ErrorActionPreference = "Stop"
# Windows PowerShell downloads many times slower while it draws a progress bar
$ProgressPreference = "SilentlyContinue"

function Update-ConfigFile {
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$Path, [string]$Base64)
    $bytes = [Convert]::FromBase64String($Base64)
    if ((Test-Path -LiteralPath $Path) -and [Convert]::ToBase64String([IO.File]::ReadAllBytes($Path)) -eq $Base64) { return $false }
    if ($PSCmdlet.ShouldProcess($Path)) { [IO.File]::WriteAllBytes($Path, $bytes) }
    return $true
}

function Update-RegistryValue {
    [CmdletBinding(SupportsShouldProcess)]
    param([string]$Name, [string[]]$Value, [string]$Type)
    $current = (Get-ItemProperty -Path $script:Key -ErrorAction SilentlyContinue).$Name
    if (($current -join "`n") -eq ($Value -join "`n")) { return $false }
    if ($PSCmdlet.ShouldProcess($Name)) {
        $data = if ($Type -eq "String") { $Value[0] } else { $Value }
        Set-ItemProperty -Path $script:Key -Name $Name -Value $data -Type $Type
    }
    return $true
}

$configFile = "$ConfigDir\config.alloy"
$pipelineFile = "$ConfigDir\hl_pipeline.alloy"
$data = "$env:ProgramData\GrafanaLabs\Alloy\data"

$null = New-Item -ItemType Directory -Path $ConfigDir -Force
# Set before the install: the installer keeps existing values, so the first start is already right
$script:Key = "HKLM:\SOFTWARE\GrafanaLabs\Alloy"
if (-not (Test-Path -Path $script:Key)) { $null = New-Item -Path $script:Key -Force }

$changes = @(
    Update-ConfigFile -Path $configFile -Base64 $ConfigBase64
    Update-ConfigFile -Path $pipelineFile -Base64 $PipelineBase64
    Update-RegistryValue -Name "(default)" -Type String -Value "$env:ProgramFiles\GrafanaLabs\Alloy\alloy-windows-amd64.exe"
    Update-RegistryValue -Name "Arguments" -Type MultiString -Value @("run", $configFile, "--storage.path=$data", "--disable-reporting")
    Update-RegistryValue -Name "Environment" -Type MultiString -Value @(
        "HL_ALLOY_PIPELINE=$pipelineFile"
        "HL_ALLOY_BOOKMARK=$data\security-bookmark.xml"
        "HL_LOKI_PUSH_URL=http://${LokiAddress}:3100/loki/api/v1/push"
    )
)

$service = Get-Service -Name Alloy -ErrorAction SilentlyContinue
if ($service) {
    if ($changes -notcontains $true -and $service.Status -eq "Running") {
        "Alloy is already running with this config."
        return
    }
    Restart-Service -Name Alloy -Force
    $done = "Updated the Alloy config; logs go to $LokiAddress."
}
else {
    $name = "alloy-installer-windows-amd64.exe"
    $installer = Join-Path ([IO.Path]::GetTempPath()) $name
    Invoke-WebRequest -Uri "https://github.com/grafana/alloy/releases/download/v$Version/$name" -OutFile $installer -UseBasicParsing
    $actual = (Get-FileHash -Path $installer -Algorithm SHA256).Hash
    if ($actual -ne $Sha256) {
        Remove-Item -Path $installer -Force
        throw "SHA256 of $name is $actual, expected $Sha256; not installing."
    }
    $install = Start-Process -FilePath $installer -ArgumentList "/S" -Wait -PassThru
    Remove-Item -Path $installer -Force
    if ($install.ExitCode -ne 0) { throw "The Alloy installer failed with exit code $($install.ExitCode)" }
    $done = "Installed Alloy $Version; logs go to $LokiAddress."
}

# The installer ignores a failed service start, so check that it really runs
$deadline = (Get-Date).AddSeconds($StartTimeoutSeconds)
while ((Get-Service -Name Alloy -ErrorAction SilentlyContinue).Status -ne "Running") {
    if ((Get-Date) -ge $deadline) { throw "Alloy did not start within $StartTimeoutSeconds s; see the Application log." }
    Start-Sleep -Seconds 2
}
$done
