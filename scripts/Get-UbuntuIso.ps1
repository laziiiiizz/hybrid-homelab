<#
.SYNOPSIS
Downloads the Ubuntu Server 24.04 LTS ISO and verifies it against Ubuntu's published SHA256SUMS.
#>
param(
    [string]$Destination = (Join-Path $HOME 'Downloads\lab-isos')
)

$ErrorActionPreference = 'Stop'
$base = 'https://releases.ubuntu.com/24.04'
New-Item -ItemType Directory -Force -Path $Destination | Out-Null

$content = (Invoke-WebRequest -Uri "$base/SHA256SUMS" -UseBasicParsing).Content
# Windows PowerShell 5.1 returns bytes when the server sends no Content-Type
if ($content -is [byte[]]) { $content = [Text.Encoding]::UTF8.GetString($content) }
# Point releases are listed oldest first, so the last match is the newest ISO
$line = $content -split "`n" | Where-Object { $_ -match 'live-server-amd64\.iso$' } | Select-Object -Last 1
if (-not $line) { throw 'No live-server ISO listed in SHA256SUMS.' }

$expected, $name = $line -split '\s+\*?', 2
$name = $name.Trim()
$isoPath = Join-Path $Destination $name

if (-not (Test-Path $isoPath)) {
    Invoke-WebRequest -Uri "$base/$name" -OutFile $isoPath -UseBasicParsing
}

$actual = (Get-FileHash -Path $isoPath -Algorithm SHA256).Hash
if ($actual -ne $expected.ToUpper()) {
    throw "Hash mismatch for $isoPath. Expected $expected, got $actual. Delete the file and retry."
}
Write-Output "OK $isoPath $actual"
