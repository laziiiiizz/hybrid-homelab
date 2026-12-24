BeforeAll {
    $script:TeardownScript = "$PSScriptRoot/../scripts/Test-LabTeardown.ps1"
    # Stand-in for the Azure CLI: the tests never reach Azure
    function az { $global:LASTEXITCODE = 0 }
    function Invoke-Check {
        $script:Failure = $null
        $rows = [Collections.Generic.List[object]]::new()
        try { & $TeardownScript -AzureDir $Dir | ForEach-Object { $rows.Add($_) } } catch { $script:Failure = $_.Exception.Message }
        $rows
    }
}

Describe "Test-LabTeardown" {
    BeforeEach {
        $script:Dir = Join-Path $TestDrive ([guid]::NewGuid())
        New-Item -ItemType Directory $Dir | Out-Null
        Set-Content "$Dir/terraform.tfstate" '{"resources":[]}'
        Mock az { $global:LASTEXITCODE = 0; "false" } -ParameterFilter { $args[0] -eq "group" }
        Mock az { $global:LASTEXITCODE = 0; "[]" } -ParameterFilter { $args[0] -eq "resource" }
    }

    It "passes when Azure and the state file are both empty" {
        $rows = Invoke-Check
        $Failure | Should -BeNullOrEmpty
        $rows.Count | Should -Be 3
        Should -Invoke az -Times 1 -Exactly -ParameterFilter { "$args" -like "resource list --tag project=hybrid-homelab*" }
    }

    It "fails while the resource group exists" {
        Mock az { $global:LASTEXITCODE = 0; "true" } -ParameterFilter { $args[0] -eq "group" }
        Invoke-Check | Out-Null
        $Failure | Should -Be "still there: resource group gone"
    }

    It "names a tagged resource Terraform lost track of" {
        Mock az { $global:LASTEXITCODE = 0; "["; '"disk-dc01"'; "]" } -ParameterFilter { $args[0] -eq "resource" }
        $rows = Invoke-Check
        $Failure | Should -Be "still there: no tagged resource left"
        $rows[1].Detail | Should -Be "1 left disk-dc01"
    }

    It "fails while the state file lists resources" {
        Set-Content "$Dir/terraform.tfstate" '{"resources":[{"type":"a"}]}'
        Invoke-Check | Out-Null
        $Failure | Should -Be "still there: state file empty"
    }

    It "does not report success when Azure cannot be asked" {
        Mock az { $global:LASTEXITCODE = 1 } -ParameterFilter { $args[0] -eq "group" }
        $rows = Invoke-Check
        $Failure | Should -BeLike "az group exists failed*not proven"
        $rows.Count | Should -Be 0
    }
}
