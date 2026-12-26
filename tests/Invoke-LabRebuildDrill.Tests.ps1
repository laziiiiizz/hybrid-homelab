BeforeAll {
    $script:DrillScript = "$PSScriptRoot/../scripts/Invoke-LabRebuildDrill.ps1"
    $script:TfCalls = [System.Collections.Generic.List[string]]::new()
    # The stub runs in the drill script's scope; a shared hashtable carries the folder mode back
    $script:PlanCapture = @{ Mode = $null }

    # Fake terraform: records calls and returns a made-up plan
    function terraform {
        $text = $args -join " "
        $TfCalls.Add($text)
        $global:LASTEXITCODE = 0
        # A real plan file, so the test can see where it lands and whether it is removed
        if ($text -match '-out=(\S+)') {
            Set-Content -LiteralPath $Matches[1] -Value "plan"
            $PlanCapture.Mode = if ($IsWindows) { "n/a" } else { (Get-Item (Split-Path -Parent $Matches[1])).UnixFileMode }
        }
        if ($text -match ' show -json .*rebuild\.tfplan') {
            $rc = @($PlanReplaces | ForEach-Object { @{ address = $_; change = @{ actions = @("delete", "create") } } })
            $rc += @{ address = "azurerm_resource_group.lab"; change = @{ actions = @("no-op") } }
            if ($PlanUpdate) { $rc += @{ address = $PlanUpdate; change = @{ actions = @("update") } } }
            @{ resource_changes = $rc } | ConvertTo-Json -Depth 5
        } elseif ($text -match ' apply .*rebuild\.tfplan' -and $ApplyExitCode) {
            $global:LASTEXITCODE = $ApplyExitCode
        }
    }
    $script:Out = Join-Path ([IO.Path]::GetTempPath()) "rto-test.json"
    $script:DcParts = @(
        "azurerm_windows_virtual_machine.dc",
        "azurerm_virtual_machine_run_command.promote_dc",
        "time_sleep.dc_reboot",
        "azurerm_virtual_machine_run_command.dc_dns",
        "azurerm_virtual_network_dns_servers.lab",
        "azurerm_virtual_machine_run_command.account_policy",
        "azurerm_virtual_machine_run_command.audit_policy",
        "azurerm_virtual_machine_run_command.windows_exporter",
        "azurerm_virtual_machine_run_command.recycle_bin",
        "azurerm_virtual_machine_run_command.alloy",
        "azurerm_dev_test_global_vm_shutdown_schedule.dc"
    )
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

Describe "Invoke-LabRebuildDrill when the plan reaches beyond DC01" {
    It "stops before any apply" {
        $TfCalls.Clear()
        $script:ApplyExitCode = 0
        $script:PlanReplaces = $DcParts + "azurerm_linux_virtual_machine.linux"
        { & $DrillScript -Execute -ChangeApproval "CHG-test" -OutFile $Out -SyncAction {} -MembershipCheck $PassAll } |
            Should -Throw "*azurerm_linux_virtual_machine.linux*"
        @($TfCalls | Where-Object { $_ -match ' apply ' }).Count | Should -Be 0
        (Get-Content $Out -Raw | ConvertFrom-Json).result | Should -Be "FAIL"
    }
}

Describe "Invoke-LabRebuildDrill when the plan misses part of DC01" {
    It "stops before any apply without <_>" -ForEach "azurerm_windows_virtual_machine.dc", "time_sleep.dc_reboot", "azurerm_virtual_network_dns_servers.lab", "azurerm_virtual_machine_run_command.audit_policy" {
        $TfCalls.Clear()
        $script:ApplyExitCode = 0
        $missing = $_
        $script:PlanReplaces = @($DcParts | Where-Object { $_ -ne $missing })
        { & $DrillScript -Execute -ChangeApproval "CHG-test" -OutFile $Out -SyncAction {} -MembershipCheck $PassAll } |
            Should -Throw "*$missing*"
        @($TfCalls | Where-Object { $_ -match ' apply ' }).Count | Should -Be 0
    }
}

Describe "Invoke-LabRebuildDrill on a clean run" {
    BeforeAll {
        $TfCalls.Clear()
        $script:ApplyExitCode = 0
        $script:PlanUpdate = $null
        $script:PlanReplaces = $DcParts
        # The sync block runs in the drill script's scope; a shared hashtable carries the flag back
        $script:SyncFlag = @{ Done = $false }
        & $DrillScript -Execute -ChangeApproval "CHG-test" -OutFile $Out -SyncAction { $SyncFlag.Done = $true } -MembershipCheck $PassAll -PollSeconds 5
        $script:Rec = Get-Content $Out -Raw | ConvertFrom-Json
    }
    It "applies only the plan it checked" {
        $applies = @($TfCalls | Where-Object { $_ -match ' apply ' })
        $applies.Count | Should -Be 1
        $applies[0] | Should -BeLike "*rebuild.tfplan*"
    }
    It "replaces DC01 without a targeted destroy, which would take LNX01 too" {
        $plan = @($TfCalls | Where-Object { $_ -match ' plan ' })
        $plan.Count | Should -Be 1
        $plan[0] | Should -Not -Match '-destroy|-target'
        foreach ($part in $DcParts) {
            $plan[0] | Should -BeLike "*-replace=$part *"
        }
    }
    It "leaves no saved plan behind" {
        Get-ChildItem ([IO.Path]::GetTempPath()) -Filter "$($Rec.drill_id)*.tfplan" | Should -BeNullOrEmpty
    }
    It "writes plans only into a private, randomly named folder and removes it" {
        $outs = @($TfCalls | ForEach-Object { if ($_ -match '-out=(\S+)') { $Matches[1] } })
        $outs.Count | Should -Be 1
        $dir = Split-Path -Parent $outs[0]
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
        @($Rec.steps.name) | Should -Be @("drill_start", "destroy_plan_checked", "destroy_start", "apply_end", "sync_start", "sync_end", "checks_passed")
    }
}

Describe "Invoke-LabRebuildDrill when the rebuild would change something else" {
    It "stops before any apply" {
        $TfCalls.Clear()
        $script:ApplyExitCode = 0
        $script:PlanReplaces = $DcParts
        $script:PlanUpdate = "azurerm_network_security_group.servers"
        { & $DrillScript -Execute -ChangeApproval "CHG-test" -OutFile $Out -SyncAction {} -MembershipCheck $PassAll } |
            Should -Throw "*azurerm_network_security_group.servers*"
        @($TfCalls | Where-Object { $_ -match ' apply ' }).Count | Should -Be 0
        $script:PlanUpdate = $null
    }
}

Describe "Invoke-LabRebuildDrill when the rebuild fails" {
    It "stops instead of reporting success" {
        $script:ApplyExitCode = 1
        $script:PlanReplaces = $DcParts
        { & $DrillScript -Execute -ChangeApproval "CHG-test" -OutFile $Out -SyncAction {} -MembershipCheck $PassAll } | Should -Throw "*terraform apply*"
        (Get-Content $Out -Raw | ConvertFrom-Json).result | Should -Be "FAIL"
    }
}

Describe "Invoke-LabRebuildDrill when a check never passes" {
    It "records a timeout, not a pass" {
        $script:ApplyExitCode = 0
        $script:PlanReplaces = $DcParts
        $failM2 = { param($Id) @{ Passed = ($Id -ne "M2"); Detail = "M2 missing E1010" } }
        & $DrillScript -Execute -ChangeApproval "CHG-test" -OutFile $Out -SyncAction {} -MembershipCheck $failM2 -TimeoutMinutes 1 -PollSeconds 5 | Out-Null
        $rec = Get-Content $Out -Raw | ConvertFrom-Json
        $rec.result | Should -Be "TIMEOUT"
        ($rec.checks | Where-Object id -eq "M2").passed | Should -BeFalse
    }
}
