BeforeAll {
    $script:InstallScript = "$PSScriptRoot/../ad/Install-LabForest.ps1"

    # Stand-ins for Windows Server cmdlets so the tests run on any OS
    function Get-CimInstance { param($ClassName) }
    function Install-WindowsFeature { param($Name, [switch]$IncludeManagementTools) }
    function Install-ADDSForest {
        param($DomainName, $DomainNetbiosName, $SafeModeAdministratorPassword, [switch]$InstallDns, [switch]$NoRebootOnCompletion, [switch]$Force)
    }
    function shutdown.exe { }

    function Invoke-Install {
        & $InstallScript -DomainName "corp.lab" -NetbiosName "CORP" -SafeModePassword "Example-Only-1!"
    }
}

Describe "Install-LabForest on a member server" {
    BeforeAll {
        Mock Get-CimInstance { [pscustomobject]@{ DomainRole = 3 } }
        Mock Install-WindowsFeature { }
        Mock Install-ADDSForest { }
        Mock shutdown.exe { }
        Invoke-Install
    }

    It "installs the AD DS role with its tools" {
        Should -Invoke Install-WindowsFeature -Scope Describe -Times 1 -Exactly -ParameterFilter { $Name -eq "AD-Domain-Services" -and $IncludeManagementTools }
    }

    It "creates the forest with DNS and defers the reboot" {
        Should -Invoke Install-ADDSForest -Scope Describe -Times 1 -Exactly -ParameterFilter {
            $DomainName -eq "corp.lab" -and $DomainNetbiosName -eq "CORP" -and $InstallDns -and $NoRebootOnCompletion
        }
    }

    It "passes the safe-mode password as a SecureString" {
        Should -Invoke Install-ADDSForest -Scope Describe -ParameterFilter { $SafeModeAdministratorPassword -is [securestring] }
    }

    It "schedules one delayed reboot so run-command can report back" {
        Should -Invoke shutdown.exe -Scope Describe -Times 1 -Exactly
    }
}

Describe "Install-LabForest on a server that is already a domain controller" {
    BeforeAll {
        Mock Get-CimInstance { [pscustomobject]@{ DomainRole = 5 } }
        Mock Install-WindowsFeature { }
        Mock Install-ADDSForest { }
        Mock shutdown.exe { }
        $script:Output = Invoke-Install
    }

    It "changes nothing and does not reboot" {
        Should -Invoke Install-WindowsFeature -Scope Describe -Times 0 -Exactly
        Should -Invoke Install-ADDSForest -Scope Describe -Times 0 -Exactly
        Should -Invoke shutdown.exe -Scope Describe -Times 0 -Exactly
    }

    It "says it skipped" {
        $Output | Should -Match "already a domain controller"
    }
}
