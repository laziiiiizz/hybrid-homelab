BeforeAll {
    $script:ExportScript = "$PSScriptRoot/../ad/Export-LabSecurityLog.ps1"
    # Stand-in for the Windows-only command so the tests run on any OS
    function wevtutil { $global:LASTEXITCODE = 0 }
    $script:Window = @{ Start = "2027-01-24T14:00:00Z"; End = "2027-01-24T15:00:00Z" }
}

Describe "Export-LabSecurityLog" {
    BeforeEach {
        $script:Out = Join-Path $TestDrive "$([guid]::NewGuid()).xml"
        Mock wevtutil { $global:LASTEXITCODE = 0; "<Events>"; "<Event a='1'/>"; "<Event>x</Event>"; "</Events>" }
    }

    It "writes the window's events as UTF-8 without a byte order mark" {
        & $ExportScript -OutFile $Out @Window | Should -Be "Exported 2 events to $Out"
        [IO.File]::ReadAllBytes($Out)[0] | Should -Be ([byte][char]'<')
        Should -Invoke wevtutil -Times 1 -Exactly -ParameterFilter {
            $args[1] -eq "Security" -and
            $args[2] -eq "/q:*[System[TimeCreated[@SystemTime>='2027-01-24T14:00:00Z' and @SystemTime<='2027-01-24T15:00:00Z']]]"
        }
    }

    It "never overwrites an export" {
        Set-Content -LiteralPath $Out -Value "keep"
        { & $ExportScript -OutFile $Out @Window } | Should -Throw "*never overwritten*"
        Get-Content -LiteralPath $Out | Should -Be "keep"
    }

    It "stops when the log cannot be read" {
        Mock wevtutil { $global:LASTEXITCODE = 5 }
        { & $ExportScript -OutFile $Out @Window } | Should -Throw "*exit 5*"
        Test-Path -LiteralPath $Out | Should -BeFalse
    }

    It "treats an empty window as a mistake, not as evidence" {
        Mock wevtutil { $global:LASTEXITCODE = 0; "<Events>"; "</Events>" }
        { & $ExportScript -OutFile $Out @Window } | Should -Throw "*no events*"
    }

    It "refuses a window that ends before it starts and times without Z" {
        { & $ExportScript -OutFile $Out -Start $Window.End -End $Window.Start } | Should -Throw "*must be after*"
        { & $ExportScript -OutFile $Out -Start "2027-01-24 14:00" -End $Window.End } | Should -Throw
    }
}
