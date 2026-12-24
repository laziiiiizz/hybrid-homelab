BeforeAll {
    $script:DrillScript = "$PSScriptRoot/../scripts/Invoke-LabRebuildDrill.ps1"
    $script:TfCalls = [System.Collections.Generic.List[string]]::new()
    # The stub runs in the drill script's scope; a shared hashtable carries the folder mode back
    $script:PlanCapture = @{ Mode = $null }

    # Stand-in for terraform: records calls, answers "show -json" from $PlanDeletes
    function terraform {
        $text = $args -join " "
        $TfCalls.Add($text)
        $global:LASTEXITCODE = 0
        # A real plan file, so the test can see where it lands and whether it is removed
        if ($text -match '-out=(\S+)') {
            Set-Content -LiteralPath $Matches[1] -Value "plan"
            $PlanCapture.Mode = if ($IsWindows) { "n/a" } else { (Get-Item (Split-Path -Parent $Matches[1])).UnixFileMode }
        }
        if ($text -match ' show -json .*destroy\.tfplan') {
            @{ resource_changes = @($PlanDeletes | ForEach-Object { @{ address = $_; change = @{ actions = @("delete") } } }) } | ConvertTo-Json -Depth 5
        } elseif ($text -match ' show -json .*rebuild\.tfplan') {
            $creates = if ($null -ne $PlanCreates) { $PlanCreates } else { $PlanDeletes }
            $rc = @($creates | ForEach-Object { @{ address = $_; change = @{ actions = @("create") } } })
            $rc += @{ address = "azurerm_resource_group.lab"; change = @{ actions = @("no-op") } }
            if ($PlanUpdate) { $rc += @{ address = $PlanUpdate; change = @{ actions = @("update") } } }
            @{ resource_changes = $rc } | ConvertTo-Json -Depth 5
        } elseif ($text -match ' apply .*rebuild\.tfplan' -and $ApplyExitCode) {
            $global:LASTEXITCODE = $ApplyExitCode
        }
    }
    $script:Out = Join-Path ([IO.Path]::GetTempPath()) "rto-test.json"
    $script:PassAll = { param($Id) @{ Passed = $true; Detail = "ok" } }
}

Describe "Invoke-LabRebuildDrill without -Execute" {
    It "writes the plan and calls terraform not at all" {
        $TfCalls.Clear()
        & $DrillScript -OutFile $Out | Should -BeLike "Dry run*"
        $TfCalls.Count | Should -Be 0
        (Get-Content $Out -Raw | ConvertFrom-Json).mode | Should -Be "dry-run"
    }
}

Describe "Invoke-LabRebuildDrill input checks" {
    It "refuses -Execute without a change approval" {
        { & $DrillScript -Execute -OutFile $Out -SyncAction {} -MembershipCheck $PassAll } | Should -Throw "*ChangeApproval*"
    }
    It "refuses -Execute without the sync and check script blocks" {
        { & $DrillScript -Execute -ChangeApproval "CHG-test" -OutFile $Out } | Should -Throw "*SyncAction*"
    }
}

Describe "Invoke-LabRebuildDrill when the destroy plan reaches beyond DC01" {
    It "stops before any apply" {
        $TfCalls.Clear()
        $script:ApplyExitCode = 0
        $script:PlanDeletes = @("azurerm_windows_virtual_machine.dc", "azurerm_linux_virtual_machine.linux")
        { & $DrillScript -Execute -ChangeApproval "CHG-test" -OutFile $Out -SyncAction {} -MembershipCheck $PassAll } |
            Should -Throw "*azurerm_linux_virtual_machine.linux*"
        @($TfCalls | Where-Object { $_ -match ' apply ' }).Count | Should -Be 0
        (Get-Content $Out -Raw | ConvertFrom-Json).result | Should -Be "FAIL"
    }
}

Describe "Invoke-LabRebuildDrill on a clean run" {
    BeforeAll {
        $TfCalls.Clear()
        $script:ApplyExitCode = 0
        $script:PlanUpdate = $null
        $script:PlanDeletes = @("azurerm_windows_virtual_machine.dc", "azurerm_virtual_machine_run_command.promote_dc")
        # The sync block runs in the drill script's scope; a shared hashtable carries the flag back
        $script:SyncFlag = @{ Done = $false }
        & $DrillScript -Execute -ChangeApproval "CHG-test" -OutFile $Out -SyncAction { $SyncFlag.Done = $true } -MembershipCheck $PassAll -PollSeconds 5
        $script:Rec = Get-Content $Out -Raw | ConvertFrom-Json
    }
    It "applies the saved destroy plan, then the checked rebuild plan" {
        $applies = @($TfCalls | Where-Object { $_ -match ' apply ' })
        $applies.Count | Should -Be 2
        $applies[0] | Should -BeLike "*destroy.tfplan*"
        $applies[1] | Should -BeLike "*rebuild.tfplan*"
    }
    It "leaves no saved plan behind" {
        Get-ChildItem ([IO.Path]::GetTempPath()) -Filter "$($Rec.drill_id)*.tfplan" | Should -BeNullOrEmpty
    }
    It "writes plans only into a private, randomly named folder and removes it" {
        $outs = @($TfCalls | ForEach-Object { if ($_ -match '-out=(\S+)') { $Matches[1] } })
        $outs.Count | Should -Be 2
        $dir = Split-Path -Parent $outs[0]
        Split-Path -Parent $outs[1] | Should -Be $dir
        $dir.TrimEnd('\', '/') | Should -Not -Be ([IO.Path]::GetTempPath().TrimEnd('\', '/'))
        Split-Path -Leaf $dir | Should -Not -BeLike "*$($Rec.drill_id)*"
        Test-Path -LiteralPath $dir | Should -BeFalse
        $PlanCapture.Mode | Should -Not -BeNullOrEmpty
    }
    It "makes the plan folder owner-only on Linux" -Skip:$IsWindows {
        $PlanCapture.Mode | Should -Be ([IO.UnixFileMode]"UserRead, UserWrite, UserExecute")
    }
    It "runs the sync and passes all four checks" {
        $SyncFlag.Done | Should -BeTrue
        @($Rec.checks | Where-Object passed).Count | Should -Be 4
        $Rec.result | Should -Be "PASS"
    }
    It "records the steps in order" {
        @($Rec.steps.name) | Should -Be @("drill_start", "destroy_plan_checked", "destroy_start", "destroy_end", "apply_start", "apply_end", "sync_start", "sync_end", "checks_passed")
    }
}

Describe "Invoke-LabRebuildDrill when the rebuild would change something else" {
    It "stops before the rebuild apply" {
        $TfCalls.Clear()
        $script:ApplyExitCode = 0
        $script:PlanDeletes = @("azurerm_windows_virtual_machine.dc")
        $script:PlanUpdate = "azurerm_network_security_group.servers"
        { & $DrillScript -Execute -ChangeApproval "CHG-test" -OutFile $Out -SyncAction {} -MembershipCheck $PassAll } |
            Should -Throw "*azurerm_network_security_group.servers*"
        @($TfCalls | Where-Object { $_ -match ' apply .*rebuild' }).Count | Should -Be 0
        $script:PlanUpdate = $null
    }
}

Describe "Invoke-LabRebuildDrill when the rebuild fails" {
    It "stops instead of reporting success" {
        $script:ApplyExitCode = 1
        $script:PlanDeletes = @("azurerm_windows_virtual_machine.dc")
        { & $DrillScript -Execute -ChangeApproval "CHG-test" -OutFile $Out -SyncAction {} -MembershipCheck $PassAll } | Should -Throw "*terraform apply*"
        (Get-Content $Out -Raw | ConvertFrom-Json).result | Should -Be "FAIL"
    }
}

Describe "Invoke-LabRebuildDrill when a check never passes" {
    It "records a timeout, not a pass" {
        $script:ApplyExitCode = 0
        $script:PlanDeletes = @("azurerm_windows_virtual_machine.dc")
        $failM2 = { param($Id) @{ Passed = ($Id -ne "M2"); Detail = "M2 missing E1010" } }
        & $DrillScript -Execute -ChangeApproval "CHG-test" -OutFile $Out -SyncAction {} -MembershipCheck $failM2 -TimeoutMinutes 1 -PollSeconds 5 | Out-Null
        $rec = Get-Content $Out -Raw | ConvertFrom-Json
        $rec.result | Should -Be "TIMEOUT"
        ($rec.checks | Where-Object id -eq "M2").passed | Should -BeFalse
    }
}
