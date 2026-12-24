#Requires -Version 5.1
<#
.SYNOPSIS
    Exports the Security log of this domain controller for one drill window as XML.
.DESCRIPTION
    Run it on DC01 as an administrator. hl_evidence compares the file with Loki, which shows
    whether any event was lost on the way. The log is only read. An existing file is refused.
.EXAMPLE
    .\ad\Export-LabSecurityLog.ps1 -OutFile C:\evidence\security.xml -Start 2027-01-24T14:00:00Z -End 2027-01-24T15:20:00Z
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutFile,
    [Parameter(Mandatory)][ValidatePattern('^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$')][string]$Start,
    [Parameter(Mandatory)][ValidatePattern('^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$')][string]$End
)

$ErrorActionPreference = "Stop"
if (Test-Path -LiteralPath $OutFile) { throw "$OutFile exists; exports are never overwritten" }
# Fixed-width UTC text sorts in time order
if ([string]::CompareOrdinal($End, $Start) -le 0) { throw "-End must be after -Start" }

$query = "*[System[TimeCreated[@SystemTime>='$Start' and @SystemTime<='$End']]]"
$xml = @(wevtutil qe Security "/q:$query" /f:xml /e:Events)
if ($LASTEXITCODE -ne 0) { throw "wevtutil could not read the Security log (exit $LASTEXITCODE)" }

$text = ($xml -join "`n") + "`n"
$count = [regex]::Matches($text, '<Event[ >]').Count
if ($count -eq 0) { throw "no events between $Start and $End; check the times are UTC" }
$path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutFile)
[IO.File]::WriteAllText($path, $text, [Text.UTF8Encoding]::new($false))
"Exported $count events to $OutFile"
