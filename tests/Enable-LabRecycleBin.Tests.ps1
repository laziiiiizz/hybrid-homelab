BeforeAll {
    $script:EnableScript = "$PSScriptRoot/../ad/Enable-LabRecycleBin.ps1"

    # Stand-ins for the ActiveDirectory cmdlets so the tests run without a domain
    function Get-ADForest { }
    function Get-ADOptionalFeature { param($Identity) }
    function Enable-ADOptionalFeature { param($Identity, $Scope, $Target, [switch]$Confirm) }
}

Describe "Enable-LabRecycleBin on a new forest" {
    BeforeAll {
        Mock Get-ADForest { [pscustomobject]@{ Name = "corp.lab" } }
        Mock Get-ADOptionalFeature { [pscustomobject]@{ Name = "Recycle Bin Feature"; EnabledScopes = @() } }
        Mock Enable-ADOptionalFeature { }
        $script:Output = & $EnableScript
    }

    It "turns the Recycle Bin on for the whole forest" {
        Should -Invoke Enable-ADOptionalFeature -Times 1 -Exactly -Scope Describe -ParameterFilter {
            $Identity -eq "Recycle Bin Feature" -and $Scope -eq "ForestOrConfigurationSet" -and $Target -eq "corp.lab"
        }
    }

    It "says it changed something" {
        $Output | Should -Be "Recycle Bin enabled for corp.lab."
    }
}

Describe "Enable-LabRecycleBin when it is already on" {
    It "changes nothing" {
        Mock Get-ADForest { [pscustomobject]@{ Name = "corp.lab" } }
        Mock Get-ADOptionalFeature { [pscustomobject]@{ Name = "Recycle Bin Feature"; EnabledScopes = @("CN=Partitions,CN=Configuration,DC=corp,DC=lab") } }
        Mock Enable-ADOptionalFeature { }

        & $EnableScript | Should -Be "Recycle Bin already enabled."
        Should -Invoke Enable-ADOptionalFeature -Times 0 -Exactly
    }
}
