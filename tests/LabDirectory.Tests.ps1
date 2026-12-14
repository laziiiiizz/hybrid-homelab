BeforeAll {
    Import-Module "$PSScriptRoot/../ad/LabDirectory.psm1" -Force

    function New-Person($EmpNo, $Department, $Title, $Status = "Active", $Manager = "") {
        [pscustomobject]@{
            empNo = $EmpNo; givenName = "Given$EmpNo"; familyName = "Family$EmpNo"; email = "$EmpNo@example.com"
            department = $Department; title = $Title; managerEmpNo = $Manager; status = $Status
        }
    }

    $script:Staff = @(
        New-Person "E1" "Finance" "Accounts Payable Clerk" -Manager "E3"
        New-Person "E2" "Finance" "Payments Approver" -Manager "E3"
        New-Person "E3" "Finance" "Controller"
        New-Person "E4" "IT" "Systems Administrator" -Status "Terminated"
    )
    $script:AllOus = @("Corp", "Corp/Users", "Corp/Groups", "Corp/Servers", "Corp/Workstations", "Corp/Disabled",
        "Corp/Users/Finance", "Corp/Users/IT")
    $script:AllGroups = @("GG-Finance", "GG-IT", "Linux-Admins", "Payments-Approve", "Payments-Initiate")

    function Get-Steps($Plan, $Action) { @($Plan | Where-Object Action -eq $Action) }
}

Describe "midPoint owns payment memberships" {
    It "leaves revoked and granted memberships alone across syncs" {
        $users = @{
            E1 = @{ Ou = "Corp/Users/Finance"; Enabled = $true; Groups = @("GG-Finance"); Manager = "E3" }
            E2 = @{ Ou = "Corp/Users/Finance"; Enabled = $true; Groups = @("GG-Finance"); Manager = "E3" }
            E3 = @{ Ou = "Corp/Users/Finance"; Enabled = $true; Groups = @("GG-Finance", "Payments-Approve"); Manager = $null }
            E4 = @{ Ou = "Corp/Users/IT"; Enabled = $true; Groups = @("GG-IT", "Payments-Initiate"); Manager = $null }
        }
        $plan = Get-LabDirectoryPlan -Employees $Staff -Users $users -Ous $AllOus -Groups $AllGroups -PaymentGroupOwner MidPoint
        $plan | Where-Object { $_.Detail.Group -like "Payments-*" } | Should -BeNullOrEmpty
        (Get-Steps $plan "DisableUser").Target | Should -Be "E4"
        (Get-Steps $plan "RemoveMember").Detail.Group | Should -Be "GG-IT"
    }
}

Describe "Get-LabDirectoryPlan on an empty directory" {
    BeforeAll {
        $script:Plan = Get-LabDirectoryPlan -Employees $Staff -Users @{} -Ous @() -Groups @()
    }

    It "creates every OU and managed group" {
        (Get-Steps $Plan "CreateOu").Target | Should -Be $AllOus
        (Get-Steps $Plan "CreateGroup").Target | Sort-Object | Should -Be $AllGroups
    }

    It "creates a leaver disabled in the Disabled OU with no groups" {
        $leaver = Get-Steps $Plan "CreateUser" | Where-Object Target -eq "E4"
        $leaver.Detail.Enabled | Should -BeFalse
        $leaver.Detail.Ou | Should -Be "Corp/Disabled"
        Get-Steps $Plan "AddMember" | Where-Object Target -eq "E4" | Should -BeNullOrEmpty
    }

    It "puts the clerk and the approver in separate payment groups" {
        $adds = Get-Steps $Plan "AddMember"
        ($adds | Where-Object Target -eq "E1").Detail.Group | Should -Be @("GG-Finance", "Payments-Initiate")
        ($adds | Where-Object Target -eq "E2").Detail.Group | Should -Be @("GG-Finance", "Payments-Approve")
        ($adds | Where-Object Target -eq "E3").Detail.Group | Should -Be @("GG-Finance")
    }

    It "sets managers only after every account is created" {
        $actions = @($Plan.Action)
        $lastCreate = [array]::LastIndexOf($actions, "CreateUser")
        $firstManager = [array]::IndexOf($actions, "SetManager")
        $firstManager | Should -BeGreaterThan $lastCreate
        (Get-Steps $Plan "SetManager" | Where-Object Target -eq "E1").Detail.Manager | Should -Be "E3"
    }
}

Describe "Get-LabDirectoryPlan on a directory that already matches" {
    It "returns no steps" {
        $users = @{
            E1 = @{ Ou = "Corp/Users/Finance"; Enabled = $true; Groups = @("GG-Finance", "Payments-Initiate"); Manager = "E3" }
            E2 = @{ Ou = "Corp/Users/Finance"; Enabled = $true; Groups = @("GG-Finance", "Payments-Approve"); Manager = "E3" }
            E3 = @{ Ou = "Corp/Users/Finance"; Enabled = $true; Groups = @("GG-Finance"); Manager = $null }
            E4 = @{ Ou = "Corp/Disabled"; Enabled = $false; Groups = @(); Manager = $null }
        }
        Get-LabDirectoryPlan -Employees $Staff -Users $users -Ous $AllOus -Groups $AllGroups | Should -BeNullOrEmpty
    }
}

Describe "Get-LabDirectoryPlan for changes" {
    It "moves, disables and strips managed groups from a new leaver but keeps other groups" {
        $users = @{
            E1 = @{ Ou = "Corp/Users/Finance"; Enabled = $true; Groups = @("GG-Finance", "Payments-Initiate"); Manager = "E3" }
            E2 = @{ Ou = "Corp/Users/Finance"; Enabled = $true; Groups = @("GG-Finance", "Payments-Approve"); Manager = "E3" }
            E3 = @{ Ou = "Corp/Users/Finance"; Enabled = $true; Groups = @("GG-Finance"); Manager = $null }
            E4 = @{ Ou = "Corp/Users/IT"; Enabled = $true; Groups = @("GG-IT", "Remote-Desktop-Users"); Manager = $null }
        }
        $plan = Get-LabDirectoryPlan -Employees $Staff -Users $users -Ous $AllOus -Groups $AllGroups
        (Get-Steps $plan "MoveUser").Detail.Ou | Should -Be "Corp/Disabled"
        (Get-Steps $plan "DisableUser").Target | Should -Be "E4"
        (Get-Steps $plan "RemoveMember").Detail.Group | Should -Be @("GG-IT")
    }

    It "switches off a Corp/Users account with no HR record but leaves service accounts alone" {
        $users = @{
            E9    = @{ Ou = "Corp/Users/Finance"; Enabled = $true; Groups = @(); Manager = $null }
            svc01 = @{ Ou = "Corp/Servers"; Enabled = $true; Groups = @(); Manager = $null }
        }
        $plan = Get-LabDirectoryPlan -Employees $Staff -Users $users -Ous $AllOus -Groups $AllGroups
        $off = Get-Steps $plan "DisableUser"
        $off.Target | Should -Be "E9"
        $off.Detail.Reason | Should -Be "no HR record"
    }

    It "gives an active systems administrator Linux admin rights and takes them from a leaver" {
        $admins = @(
            New-Person "E5" "IT" "Systems Administrator"
            New-Person "E6" "IT" "Systems Administrator" -Status "Terminated"
        )
        $users = @{ E6 = @{ Ou = "Corp/Users/IT"; Enabled = $true; Groups = @("GG-IT", "Linux-Admins"); Manager = $null } }
        $plan = Get-LabDirectoryPlan -Employees $admins -Users $users -Ous $AllOus -Groups ($AllGroups + "Linux-Admins")
        (Get-Steps $plan "AddMember" | Where-Object Target -eq "E5").Detail.Group | Should -Be @("GG-IT", "Linux-Admins")
        (Get-Steps $plan "RemoveMember" | Where-Object Target -eq "E6").Detail.Group | Sort-Object | Should -Be @("GG-IT", "Linux-Admins")
    }

    It "moves a mover to the new department and swaps department groups" {
        $mover = @(New-Person "E3" "IT" "Controller")
        $users = @{ E3 = @{ Ou = "Corp/Users/Finance"; Enabled = $true; Groups = @("GG-Finance"); Manager = $null } }
        $plan = Get-LabDirectoryPlan -Employees $mover -Users $users -Ous $AllOus -Groups $AllGroups
        (Get-Steps $plan "MoveUser").Detail.Ou | Should -Be "Corp/Users/IT"
        (Get-Steps $plan "AddMember").Detail.Group | Should -Be "GG-IT"
        (Get-Steps $plan "RemoveMember").Detail.Group | Should -Be "GG-Finance"
    }
}

Describe "OU name conversion" {
    It "round-trips a path through its distinguished name" {
        $dn = ConvertTo-OuDn "Corp/Users/Finance" "DC=corp,DC=lab"
        $dn | Should -Be "OU=Finance,OU=Users,OU=Corp,DC=corp,DC=lab"
        ConvertTo-OuPath "CN=E1,$dn" | Should -Be "Corp/Users/Finance"
    }
}

Describe "Invoke-LabDirectoryPlan" {
    BeforeAll {
        # The ActiveDirectory module is Windows-only; stubs let Pester mock its commands anywhere
        function global:New-ADOrganizationalUnit { param($Name, $Path, $ProtectedFromAccidentalDeletion) }
        function global:New-ADUser { param($Name, $SamAccountName, $UserPrincipalName, $GivenName, $Surname,
            $DisplayName, $EmailAddress, $Department, $Title, $Path, $AccountPassword, $ChangePasswordAtLogon, $Enabled) }
        $script:Password = ConvertTo-SecureString "Lab-Only-1" -AsPlainText -Force
    }

    It "creates a nested OU under its parent" {
        Mock New-ADOrganizationalUnit -ModuleName LabDirectory
        $plan = @([pscustomobject]@{ Action = "CreateOu"; Target = "Corp/Users/Finance"; Detail = @{} })
        Invoke-LabDirectoryPlan -Plan $plan -DomainDn "DC=corp,DC=lab" -UpnSuffix "corp.lab" -InitialPassword $Password
        Should -Invoke New-ADOrganizationalUnit -ModuleName LabDirectory -Times 1 -Exactly -ParameterFilter {
            $Name -eq "Finance" -and $Path -eq "OU=Users,OU=Corp,DC=corp,DC=lab"
        }
    }

    It "creates a leaver already disabled in the Disabled OU" {
        Mock New-ADUser -ModuleName LabDirectory
        $plan = Get-LabDirectoryPlan -Employees @($Staff[3]) -Users @{} -Ous $AllOus -Groups $AllGroups
        Invoke-LabDirectoryPlan -Plan @($plan | Where-Object Action -eq "CreateUser") -DomainDn "DC=corp,DC=lab" `
            -UpnSuffix "corp.lab" -InitialPassword $Password
        Should -Invoke New-ADUser -ModuleName LabDirectory -Times 1 -Exactly -ParameterFilter {
            $SamAccountName -eq "E4" -and $Enabled -eq $false -and $Path -eq "OU=Disabled,OU=Corp,DC=corp,DC=lab" -and
            $ChangePasswordAtLogon -eq $true
        }
    }

    It "refuses an unknown action" {
        $plan = @([pscustomobject]@{ Action = "DeleteUser"; Target = "E1"; Detail = @{} })
        { Invoke-LabDirectoryPlan -Plan $plan -DomainDn "DC=corp,DC=lab" -UpnSuffix "corp.lab" -InitialPassword $Password } |
            Should -Throw "*unknown plan action*"
    }
}
