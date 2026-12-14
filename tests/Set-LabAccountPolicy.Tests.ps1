BeforeAll {
    $script:PolicyScript = "$PSScriptRoot/../ad/Set-LabAccountPolicy.ps1"

    # Stand-ins for the ActiveDirectory cmdlets so the tests run on any OS
    function Get-ADDefaultDomainPasswordPolicy { }
    function Set-ADDefaultDomainPasswordPolicy {
        param($Identity, $MinPasswordLength, $PasswordHistoryCount, $ComplexityEnabled, $ReversibleEncryptionEnabled,
            $LockoutThreshold, $LockoutDuration, $LockoutObservationWindow)
    }

    # What a new Windows Server 2025 domain starts with
    function New-DefaultPolicy {
        [pscustomobject]@{
            DistinguishedName = "DC=corp,DC=lab"; MinPasswordLength = 7; PasswordHistoryCount = 24
            ComplexityEnabled = $true; ReversibleEncryptionEnabled = $false; LockoutThreshold = 0
            LockoutDuration = [timespan]::FromMinutes(10); LockoutObservationWindow = [timespan]::FromMinutes(10)
        }
    }
}

Describe "Set-LabAccountPolicy on a new domain" {
    BeforeAll {
        Mock Get-ADDefaultDomainPasswordPolicy { New-DefaultPolicy }
        Mock Set-ADDefaultDomainPasswordPolicy { }
        $script:Output = & $PolicyScript
    }

    It "sets length 14 and locks out after 5 bad tries for 15 minutes" {
        Should -Invoke Set-ADDefaultDomainPasswordPolicy -Times 1 -Exactly -Scope Describe -ParameterFilter {
            $Identity -eq "DC=corp,DC=lab" -and $MinPasswordLength -eq 14 -and $LockoutThreshold -eq 5 -and
            $LockoutDuration -eq [timespan]::FromMinutes(15) -and $LockoutObservationWindow -eq [timespan]::FromMinutes(15)
        }
    }

    It "leaves settings that already match alone" {
        Should -Invoke Set-ADDefaultDomainPasswordPolicy -Scope Describe -ParameterFilter {
            $null -eq $PasswordHistoryCount -and $null -eq $ComplexityEnabled
        }
    }

    It "says what it changed" {
        $Output | Should -Be "Changed: LockoutDuration, LockoutObservationWindow, LockoutThreshold, MinPasswordLength"
    }
}

Describe "Set-LabAccountPolicy on a domain that already matches" {
    It "changes nothing" {
        Mock Get-ADDefaultDomainPasswordPolicy {
            $p = New-DefaultPolicy
            $p.MinPasswordLength = 14; $p.LockoutThreshold = 5
            $p.LockoutDuration = [timespan]::FromMinutes(15); $p.LockoutObservationWindow = [timespan]::FromMinutes(15)
            $p
        }
        Mock Set-ADDefaultDomainPasswordPolicy { }

        & $PolicyScript | Should -Be "Account policy already matches."
        Should -Invoke Set-ADDefaultDomainPasswordPolicy -Times 0 -Exactly
    }
}

Describe "Set-LabAccountPolicy with reversible encryption on" {
    It "turns it off, because it stores passwords in a recoverable form" {
        Mock Get-ADDefaultDomainPasswordPolicy { $p = New-DefaultPolicy; $p.ReversibleEncryptionEnabled = $true; $p }
        Mock Set-ADDefaultDomainPasswordPolicy { }

        & $PolicyScript | Out-Null
        Should -Invoke Set-ADDefaultDomainPasswordPolicy -Times 1 -Exactly -ParameterFilter { $ReversibleEncryptionEnabled -eq $false }
    }
}

Describe "Set-LabAccountPolicy input checks" {
    It "refuses a length AD cannot enforce without the relax setting" {
        { & $PolicyScript -MinLength 15 } | Should -Throw
    }
}
