#Requires -Version 5.1
<#
.SYNOPSIS
    Makes Alloy read the Security log again from a given time, after a Loki outage.
.DESCRIPTION
    Run it on DC01 as an administrator, once Loki is ready. Alloy saves its place when it reads an
    event, not when Loki stores it, so a restart during an outage skips events. Events Loki already
    has are sent again and stored once. The old bookmark is kept next to the new one.
.EXAMPLE
    .\ad\Reset-AlloyBookmark.ps1 -Since 2027-01-24T14:00:00Z
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$')][string]$Since,
    [string]$BookmarkPath = "$env:ProgramData\GrafanaLabs\Alloy\data\security-bookmark.xml",
    [string]$LogName = "Security"
)

$ErrorActionPreference = "Stop"
$last = Get-WinEvent -LogName $LogName -FilterXPath "*[System[TimeCreated[@SystemTime<'$Since']]]" -MaxEvents 1
if (-not $last) { throw "$LogName has no event before $Since" }

$old = if (Test-Path -LiteralPath $BookmarkPath) { [IO.File]::ReadAllText($BookmarkPath) } else { "" }
if ($old -match "RecordId='(\d+)'" -and [long]$Matches[1] -le $last.RecordId) {
    throw "Alloy is already at $($Matches[1]), before event $($last.RecordId); nothing to read again"
}

$start = [DateTimeOffset]::Parse($Since, [Globalization.CultureInfo]::InvariantCulture)
if ($start -lt [DateTimeOffset]::UtcNow.AddHours(-1)) {
    Write-Warning "Loki refuses events more than one hour older than the newest it has; check the start of the gap."
}

# Without the closing NUL, Alloy ignores the file and skips ahead
$text = "<BookmarkList>`r`n  <Bookmark Channel='$LogName' RecordId='$($last.RecordId)' IsCurrent='true'/>`r`n</BookmarkList>`0"
Stop-Service -Name Alloy
try {
    if ($old) { Copy-Item -LiteralPath $BookmarkPath -Destination "$BookmarkPath.$(Get-Date -Format yyyyMMddHHmmss).bak" }
    [IO.File]::WriteAllText($BookmarkPath, $text, [Text.Encoding]::ASCII)
}
finally { Start-Service -Name Alloy }
"Alloy reads $LogName again from after event $($last.RecordId)."
