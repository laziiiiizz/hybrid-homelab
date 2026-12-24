BeforeAll {
    $script:SessionScript = "$PSScriptRoot/../scripts/Test-LabSession.ps1"
    # Every tool looks installed, so the tests do not depend on the machine
    function Get-Check($Rows, [string]$Name) { $Rows | Where-Object Check -EQ $Name }
    function Invoke-Check([hashtable]$Extra = @{}) {
        $p = @{
            VmHourlyUsd = 0.06; IdleHourlyUsd = 0.02; SessionHours = 3; AzureDir = $Dir; SshKey = "$Dir/key"
            Now = [datetimeoffset]"2027-01-24T14:00:00Z"
        }
        foreach ($k in $Extra.Keys) { $p[$k] = $Extra[$k] }
        $script:Failure = $null
        $rows = [Collections.Generic.List[object]]::new()
        try { & $SessionScript @p | ForEach-Object { $rows.Add($_) } } catch { $script:Failure = $_.Exception.Message }
        $rows
    }
}

Describe "Test-LabSession" {
    BeforeEach {
        $script:Dir = Join-Path $TestDrive ([guid]::NewGuid())
        New-Item -ItemType Directory $Dir | Out-Null
        Set-Content "$Dir/key" "synthetic"
        Set-Content "$Dir/terraform.tfvars" 'subscription_id = "11111111-2222-3333-4444-555555555555"'
        Mock Get-Command { [pscustomobject]@{ Name = $Name } } -ParameterFilter { $Name -in "terraform", "az", "ssh" }
    }

    It "passes a ready machine and states the cost" {
        $rows = Invoke-Check
        $Failure | Should -BeNullOrEmpty
        # 09:00 in New York, so 13 hours to 22:00: 13 x 0.08 + 24 x 0.02
        (Get-Check $rows "worst-case cost under the cap").Detail | Should -Be "expected 0.24, worst case 1.52, cap 5.00 USD"
    }

    It "stops when a forgotten destroy could pass the cap" {
        Invoke-Check @{ VmHourlyUsd = 0.4 } | Out-Null
        $Failure | Should -Be "not ready: worst-case cost under the cap"
    }

    It "uses the shutdown time from terraform.tfvars" {
        Add-Content "$Dir/terraform.tfvars" 'shutdown_time = "1100"'
        $rows = Invoke-Check
        (Get-Check $rows "session ends before the automatic shutdown").Detail | Should -Be "shutdown in 2.0 h"
        $Failure | Should -Be "not ready: session ends before the automatic shutdown"
    }

    It "counts to the next day's shutdown when today's has passed" {
        $rows = Invoke-Check @{ Now = [datetimeoffset]"2027-01-25T04:00:00Z" }
        (Get-Check $rows "session ends before the automatic shutdown").Detail | Should -Be "shutdown in 23.0 h"
    }

    It "stops when an earlier lab is still in the state file" {
        Set-Content "$Dir/terraform.tfstate" '{"resources":[{"type":"a"},{"type":"b"}]}'
        Invoke-Check | Out-Null
        $Failure | Should -Be "not ready: no lab left from last time"
    }

    It "accepts the state file a finished destroy leaves behind" {
        Set-Content "$Dir/terraform.tfstate" '{"resources":[]}'
        Invoke-Check | Out-Null
        $Failure | Should -BeNullOrEmpty
    }

    It "stops on example values and never prints the settings" {
        Copy-Item "$PSScriptRoot/../azure/terraform.tfvars.example" "$Dir/terraform.tfvars" -Force
        $rows = Invoke-Check
        $Failure | Should -Be "not ready: terraform.tfvars filled in"
        ($rows | Out-String) | Should -Not -Match "00000000|203\.0\.113"
    }

    It "names a missing tool" {
        Mock Get-Command { } -ParameterFilter { $Name -eq "az" }
        Invoke-Check | Out-Null
        $Failure | Should -Be "not ready: az installed"
    }
}
