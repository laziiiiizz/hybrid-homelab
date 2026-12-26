BeforeAll {
    $script:ResetScript = "$PSScriptRoot/../ad/Reset-AlloyBookmark.ps1"
    # Stand-ins for the Windows-only commands so the tests run on any OS
    function Get-WinEvent { [CmdletBinding()] param($LogName, $FilterXPath, $MaxEvents) }
    function Stop-Service { [CmdletBinding()] param($Name) }
    function Start-Service { [CmdletBinding()] param($Name) }
    function Get-Bookmark([int]$RecordId) {
        "<BookmarkList>`r`n  <Bookmark Channel='Security' RecordId='$RecordId' IsCurrent='true'/>`r`n</BookmarkList>`0"
    }
}

Describe "Reset-AlloyBookmark" {
    BeforeEach {
        $script:Bookmark = Join-Path $TestDrive "$([guid]::NewGuid()).xml"
        [IO.File]::WriteAllText($Bookmark, (Get-Bookmark 900))
        $script:Since = [DateTime]::UtcNow.AddMinutes(-20).ToString("yyyy-MM-ddTHH:mm:ssZ")
        $script:Calls = [Collections.Generic.List[string]]::new()
        Mock Get-WinEvent { [pscustomobject]@{ RecordId = 412 } }
        Mock Stop-Service { $Calls.Add("stop $([IO.File]::ReadAllText($Bookmark) -match "'900'")") }
        Mock Start-Service { $Calls.Add("start $([IO.File]::ReadAllText($Bookmark) -match "'412'")") }
    }

    It "moves the bookmark to the last event before the outage while Alloy is stopped" {
        & $ResetScript -Since $Since -BookmarkPath $Bookmark | Should -BeLike "*412*"
        $Calls | Should -Be @("stop True", "start True")
        Should -Invoke Get-WinEvent -Times 1 -Exactly -ParameterFilter {
            $LogName -eq "Security" -and $MaxEvents -eq 1 -and $FilterXPath -eq "*[System[TimeCreated[@SystemTime<'$Since']]]"
        }
    }

    It "writes the exact bytes Alloy writes, with the NUL at the end" {
        & $ResetScript -Since $Since -BookmarkPath $Bookmark
        [IO.File]::ReadAllBytes($Bookmark) | Should -Be ([Text.Encoding]::ASCII.GetBytes((Get-Bookmark 412)))
    }

    It "keeps a copy of the old bookmark" {
        & $ResetScript -Since $Since -BookmarkPath $Bookmark
        $copies = @(Get-ChildItem -Path "$Bookmark.*.bak")
        $copies.Count | Should -Be 1
        [IO.File]::ReadAllText($copies[0].FullName) | Should -Be (Get-Bookmark 900)
    }

    It "never moves the bookmark forward, which would skip events" {
        Mock Get-WinEvent { [pscustomobject]@{ RecordId = 901 } }
        { & $ResetScript -Since $Since -BookmarkPath $Bookmark } | Should -Throw "*already at 900*"
        [IO.File]::ReadAllText($Bookmark) | Should -Be (Get-Bookmark 900)
        $Calls.Count | Should -Be 0
    }

    It "repairs an empty bookmark" {
        [IO.File]::WriteAllText($Bookmark, "")
        & $ResetScript -Since $Since -BookmarkPath $Bookmark
        [IO.File]::ReadAllText($Bookmark) | Should -Be (Get-Bookmark 412)
    }

    It "changes nothing when the log no longer reaches back that far" {
        Mock Get-WinEvent { throw "No events were found" }
        { & $ResetScript -Since $Since -BookmarkPath $Bookmark } | Should -Throw "*No events were found*"
        $Calls.Count | Should -Be 0
    }

    It "warns when Loki may refuse the oldest events" {
        $old = [DateTime]::UtcNow.AddMinutes(-90).ToString("yyyy-MM-ddTHH:mm:ssZ")
        & $ResetScript -Since $old -BookmarkPath $Bookmark -WarningVariable warned -WarningAction SilentlyContinue
        "$warned" | Should -BeLike "*one hour*"
        [IO.File]::WriteAllText($Bookmark, (Get-Bookmark 900))
        & $ResetScript -Since $Since -BookmarkPath $Bookmark -WarningVariable quiet
        "$quiet" | Should -BeNullOrEmpty
    }

    It "starts Alloy again even when the bookmark cannot be written" {
        Mock Copy-Item { throw "disk full" }
        { & $ResetScript -Since $Since -BookmarkPath $Bookmark } | Should -Throw "*disk full*"
        Should -Invoke Start-Service -Times 1 -Exactly
        [IO.File]::ReadAllText($Bookmark) | Should -Be (Get-Bookmark 900)
    }

    It "refuses a time that is not UTC" {
        { & $ResetScript -Since "2027-01-24 14:00" -BookmarkPath $Bookmark } | Should -Throw
    }
}
