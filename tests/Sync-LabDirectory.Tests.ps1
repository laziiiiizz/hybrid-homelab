BeforeAll {
    $script:Sync = "$PSScriptRoot/../ad/Sync-LabDirectory.ps1"
    Import-Module "$PSScriptRoot/../ad/LabDirectory.psm1" -Force

    # Empty stand-in so Import-Module ActiveDirectory works on machines without RSAT
    $stub = New-Item -ItemType Directory (Join-Path $TestDrive "modules/ActiveDirectory")
    Set-Content (Join-Path $stub "ActiveDirectory.psm1") ""
    $script:OldModulePath = $env:PSModulePath
    $env:PSModulePath = (Join-Path $TestDrive "modules") + [IO.Path]::PathSeparator + $env:PSModulePath

    $script:HrFile = Join-Path $TestDrive "employees.csv"
    @(
        "empNo,givenName,familyName,email,department,title,managerEmpNo,status,hireDate,terminationDate"
        "E1,Ava,Garcia,e1@example.com,Finance,Accounts Payable Clerk,,Active,2019-02-01,"
        "E4,Ivy,Stone,e4@example.com,IT,Systems Administrator,,Terminated,2020-01-01,2026-12-01"
    ) | Set-Content $HrFile

    # E1 already matches; E4 is a new leaver still enabled in IT with the IT group
    $script:LiveState = @{
        Ous    = @("Corp", "Corp/Users", "Corp/Groups", "Corp/Servers", "Corp/Workstations", "Corp/Disabled",
            "Corp/Users/Finance", "Corp/Users/IT")
        Groups = @("GG-Finance", "GG-IT", "Linux-Admins", "Payments-Approve", "Payments-Initiate")
        Users  = @{
            E1 = @{ Ou = "Corp/Users/Finance"; Enabled = $true; Groups = @("GG-Finance", "Payments-Initiate"); Manager = $null }
            E4 = @{ Ou = "Corp/Users/IT"; Enabled = $true; Groups = @("GG-IT"); Manager = $null }
        }
    }
}

AfterAll {
    $env:PSModulePath = $OldModulePath
}

Describe "Sync-LabDirectory" {
    BeforeEach {
        Mock Get-LabDirectoryState { $LiveState }
        Mock Invoke-LabDirectoryPlan { }
        Mock Read-Host { throw "must not prompt" }
    }

    It "-WhatIf lists each change against the live directory and applies nothing" {
        $output = & $Sync -HrFile $HrFile -WhatIf

        Should -Invoke Get-LabDirectoryState -Times 1 -Exactly
        Should -Invoke Invoke-LabDirectoryPlan -Times 0 -Exactly
        $output | Should -Contain "MoveUser      E4 -> Corp/Disabled"
        $output | Should -Contain "DisableUser   E4"
        $output | Should -Contain "RemoveMember  E4 -> GG-IT"
        $output | Where-Object { $_ -like "*E1*" } | Should -BeNullOrEmpty
    }

    It "keeps a reviewed role revoked when midPoint owns payments" {
        Mock Get-LabDirectoryState {
            $state = $LiveState.Clone()
            $state.Users = $LiveState.Users.Clone()
            $state.Users.E1 = $LiveState.Users.E1.Clone()
            $state.Users.E1.Groups = @("GG-Finance")
            $state
        }
        $output = & $Sync -HrFile $HrFile -PaymentGroupOwner MidPoint -WhatIf
        $output | Where-Object { $_ -like "*Payments-Initiate*" } | Should -BeNullOrEmpty
        $output | Should -Contain "DisableUser   E4"
    }

    It "keeps the ownership setting between runs and rejects conflicting overrides" {
        $ad = New-Item -ItemType Directory (Join-Path $TestDrive "ad")
        Copy-Item $Sync, "$PSScriptRoot/../ad/LabDirectory.psm1" -Destination $ad.FullName
        $copy = Join-Path $ad.FullName "Sync-LabDirectory.ps1"
        Set-Content (Join-Path $TestDrive ".env") "PAYMENT_GROUP_OWNER=MidPoint"
        foreach ($run in 1..2) {
            $output = & $copy -HrFile $HrFile -PlanOnly
            $output | Should -Contain ("{0,-13} {1}" -f "AddMember", 1)
        }
        { & $copy -HrFile $HrFile -PaymentGroupOwner HR -PlanOnly } | Should -Throw "*PAYMENT_GROUP_OWNER*"
    }

    It "applies the same plan without -WhatIf" {
        $password = ConvertTo-SecureString "Test-only-1!" -AsPlainText -Force
        & $Sync -HrFile $HrFile -InitialPassword $password | Out-Null

        Should -Invoke Invoke-LabDirectoryPlan -Times 1 -Exactly -ParameterFilter {
            ($Plan.Action -join ",") -eq "MoveUser,DisableUser,RemoveMember"
        }
    }

    It "-PlanOnly previews an empty domain without reading AD" {
        $output = & $Sync -HrFile $HrFile -PlanOnly

        Should -Invoke Get-LabDirectoryState -Times 0 -Exactly
        $output | Should -Contain ("{0,-13} {1}" -f "CreateUser", 2)
    }
}
