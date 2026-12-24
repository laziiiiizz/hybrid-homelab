BeforeAll {
    $script:AuditScript = "$PSScriptRoot/../ad/Set-LabAuditPolicy.ps1"
    # One shared list, so the stub records calls whichever scope it runs in
    $script:SetCalls = [System.Collections.Generic.List[string]]::new()

    # Stand-in for auditpol.exe: answers /get from $AuditState and records every /set
    function auditpol {
        $text = $args -join " "
        $global:LASTEXITCODE = 0
        if ($text -match '/get /subcategory:(.+) /r$') {
            $name = $Matches[1]
            "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting"
            "DC01,System,$name,{0},$($AuditState[$name]),"
        } elseif ($text -match '/set /subcategory:(.+) /success:enable /failure:enable$') {
            $SetCalls.Add($Matches[1])
            $global:LASTEXITCODE = $SetExitCode
        }
    }
}

Describe "Set-LabAuditPolicy on a new domain controller" {
    BeforeAll {
        $script:SetExitCode = 0
        $SetCalls.Clear()
        # Windows Server 2025 defaults: Kerberos failures are not audited
        $script:AuditState = @{
            "Kerberos Authentication Service" = "Success"
            "Credential Validation"           = "Success and Failure"
            "User Account Management"         = "Success and Failure"
            "Security Group Management"       = "Success and Failure"
        }
        $script:Output = & $AuditScript
    }

    It "turns on failure auditing for Kerberos logons, which name the source address of a lockout" {
        @($SetCalls) | Should -Be @("Kerberos Authentication Service")
    }

    It "says what it changed" {
        $Output | Should -Be "Changed: Kerberos Authentication Service"
    }
}

Describe "Set-LabAuditPolicy when group changes are not audited" {
    It "turns on Security Group Management, which logs member added and removed (4728-4757)" {
        $script:SetExitCode = 0
        $SetCalls.Clear()
        $script:AuditState = @{
            "Kerberos Authentication Service" = "Success and Failure"
            "Credential Validation"           = "Success and Failure"
            "User Account Management"         = "Success and Failure"
            "Security Group Management"       = "No Auditing"
        }
        & $AuditScript | Should -Be "Changed: Security Group Management"
        @($SetCalls) | Should -Be @("Security Group Management")
    }
}

Describe "Set-LabAuditPolicy when everything is audited" {
    It "changes nothing" {
        $script:SetExitCode = 0
        $SetCalls.Clear()
        $script:AuditState = @{
            "Kerberos Authentication Service" = "Success and Failure"
            "Credential Validation"           = "Success and Failure"
            "User Account Management"         = "Success and Failure"
            "Security Group Management"       = "Success and Failure"
        }
        & $AuditScript | Should -Be "Audit policy already matches."
        $SetCalls.Count | Should -Be 0
    }
}

Describe "Set-LabAuditPolicy when auditpol fails" {
    It "stops instead of reporting success" {
        $script:SetExitCode = 5
        $SetCalls.Clear()
        $script:AuditState = @{
            "Kerberos Authentication Service" = "No Auditing"
            "Credential Validation"           = "Success and Failure"
            "User Account Management"         = "Success and Failure"
            "Security Group Management"       = "Success and Failure"
        }
        { & $AuditScript } | Should -Throw "*auditpol*"
    }
}
