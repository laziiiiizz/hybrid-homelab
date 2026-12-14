Set-StrictMode -Version Latest

# Payment titles match the identity lab, so both labs agree on who can pay;
# Linux-Admins grants login and sudo on the Linux servers
$RoleGroups = @{
    "Accounts Payable Clerk" = "Payments-Initiate"
    "Payments Approver"      = "Payments-Approve"
    "Systems Administrator"  = "Linux-Admins"
}

function Get-DepartmentGroup([string]$Department) {
    "GG-" + ($Department -replace '\s+', '-')
}

function ConvertTo-OuDn {
    <#
    .SYNOPSIS
        Turns a path such as Corp/Users/Finance into an OU distinguished name.
    #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$DomainDn)
    $parts = $Path.Split("/")
    [array]::Reverse($parts)
    (($parts | ForEach-Object { "OU=$_" }) -join ",") + ",$DomainDn"
}

function ConvertTo-OuPath {
    <#
    .SYNOPSIS
        Turns an object or OU distinguished name into its OU path, such as Corp/Users/Finance.
    #>
    param([Parameter(Mandatory)][string]$Dn)
    $ous = @([regex]::Matches($Dn, '(?<=^|,)OU=([^,]+)') | ForEach-Object { $_.Groups[1].Value })
    [array]::Reverse($ous)
    $ous -join "/"
}

function Get-LabDirectoryPlan {
    <#
    .SYNOPSIS
        Lists the changes that make the directory match the HR feed, without touching AD.
    .PARAMETER Users
        Existing accounts under Corp, keyed by sAMAccountName: Ou, Enabled, Groups, Manager.
    #>
    param(
        [Parameter(Mandatory)][object[]]$Employees,
        [Parameter(Mandatory)][AllowEmptyCollection()][hashtable]$Users,
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Ous,
        [Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Groups,
        [ValidateSet("HR", "MidPoint")][string]$PaymentGroupOwner = "HR"
    )
    $plan = [System.Collections.Generic.List[object]]::new()
    function Add-Step([string]$Action, [string]$Target, [hashtable]$Detail = @{}) {
        $plan.Add([pscustomobject]@{ Action = $Action; Target = $Target; Detail = $Detail })
    }

    $departments = @($Employees.department | Sort-Object -Unique)
    $wantedOus = @("Corp", "Corp/Users", "Corp/Groups", "Corp/Servers", "Corp/Workstations", "Corp/Disabled") +
        @($departments | ForEach-Object { "Corp/Users/$_" })
    foreach ($ou in $wantedOus) {
        if ($Ous -notcontains $ou) { Add-Step "CreateOu" $ou }
    }

    $managedGroups = @($departments | ForEach-Object { Get-DepartmentGroup $_ }) + @($RoleGroups.Values | Sort-Object)
    foreach ($group in $managedGroups) {
        if ($Groups -notcontains $group) { Add-Step "CreateGroup" $group }
    }
    # Everything in Corp/Groups is ours, including groups of departments that no longer exist
    $managedGroups = @($managedGroups) + @($Groups) | Sort-Object -Unique

    # A later HR sync must not undo a payment review.
    $externalGroups = @()
    if ($PaymentGroupOwner -eq "MidPoint") {
        $externalGroups = @("Payments-Initiate", "Payments-Approve")
        $managedGroups = @($managedGroups | Where-Object { $_ -notin $externalGroups })
    }

    foreach ($person in $Employees) {
        $sam = $person.empNo
        $active = $person.status -eq "Active"
        $ou = if ($active) { "Corp/Users/$($person.department)" } else { "Corp/Disabled" }
        $wanted = @()
        if ($active) {
            $wanted += Get-DepartmentGroup $person.department
            if ($RoleGroups.ContainsKey($person.title) -and $RoleGroups[$person.title] -notin $externalGroups) {
                $wanted += $RoleGroups[$person.title]
            }
        }

        $current = $Users[$sam]
        if (-not $current) {
            Add-Step "CreateUser" $sam @{
                Ou = $ou; Enabled = $active; GivenName = $person.givenName; Surname = $person.familyName
                Mail = $person.email; Department = $person.department; Title = $person.title
            }
            $held = @()
        } else {
            if ($current.Ou -ne $ou) { Add-Step "MoveUser" $sam @{ Ou = $ou } }
            if ($current.Enabled -ne $active) { Add-Step ($(if ($active) { "EnableUser" } else { "DisableUser" })) $sam }
            $held = @($current.Groups | Where-Object { $managedGroups -contains $_ })
        }
        foreach ($group in $wanted) {
            if ($held -notcontains $group) { Add-Step "AddMember" $sam @{ Group = $group } }
        }
        foreach ($group in $held) {
            if ($wanted -notcontains $group) { Add-Step "RemoveMember" $sam @{ Group = $group } }
        }
    }

    # Set managers last, once every account exists
    foreach ($person in $Employees) {
        $manager = if ($person.managerEmpNo) { $person.managerEmpNo } else { $null }
        $current = $Users[$person.empNo]
        $currentManager = if ($current) { $current.Manager } else { $null }
        if ($manager -ne $currentManager) { Add-Step "SetManager" $person.empNo @{ Manager = $manager } }
    }

    # HR decides: an account under Corp/Users with no HR record is disabled, not deleted
    $known = @($Employees.empNo)
    foreach ($sam in @($Users.Keys | Sort-Object)) {
        $account = $Users[$sam]
        if ($known -notcontains $sam -and $account.Enabled -and $account.Ou -like "Corp/Users*") {
            Add-Step "DisableUser" $sam @{ Reason = "no HR record" }
        }
    }
    , $plan.ToArray()
}

function Get-LabDirectoryState {
    <#
    .SYNOPSIS
        Reads the OUs, groups and accounts under Corp in the shape Get-LabDirectoryPlan expects.
    #>
    param([Parameter(Mandatory)][string]$DomainDn)
    $corp = "OU=Corp,$DomainDn"
    $ous = @(Get-ADOrganizationalUnit -Filter * -SearchBase $DomainDn |
        ForEach-Object { ConvertTo-OuPath $_.DistinguishedName } | Where-Object { $_ -like "Corp*" })
    if ($ous -notcontains "Corp") {
        return @{ Ous = @(); Groups = @(); Users = @{} }
    }
    $groups = @(Get-ADGroup -Filter * -SearchBase "OU=Groups,$corp" | ForEach-Object { $_.Name })
    $users = @{}
    foreach ($account in Get-ADUser -Filter * -SearchBase $corp -Properties Manager, MemberOf) {
        $users[$account.SamAccountName] = @{
            Ou      = ConvertTo-OuPath $account.DistinguishedName
            Enabled = [bool]$account.Enabled
            Groups  = @($account.MemberOf | ForEach-Object { ($_ -split ",")[0] -replace '^CN=' })
            Manager = if ($account.Manager) { ($account.Manager -split ",")[0] -replace '^CN=' } else { $null }
        }
    }
    @{ Ous = $ous; Groups = $groups; Users = $users }
}

function Invoke-LabDirectoryPlan {
    <#
    .SYNOPSIS
        Applies a plan from Get-LabDirectoryPlan with the ActiveDirectory module.
    #>
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Plan,
        [Parameter(Mandatory)][string]$DomainDn,
        [Parameter(Mandatory)][string]$UpnSuffix,
        [Parameter(Mandatory)][securestring]$InitialPassword
    )
    $groupOu = ConvertTo-OuDn "Corp/Groups" $DomainDn
    foreach ($step in $Plan) {
        $d = $step.Detail
        switch ($step.Action) {
            "CreateOu" {
                $parent = ($step.Target -split "/")
                $name = $parent[-1]
                $path = if ($parent.Count -gt 1) { ConvertTo-OuDn ($parent[0..($parent.Count - 2)] -join "/") $DomainDn } else { $DomainDn }
                New-ADOrganizationalUnit -Name $name -Path $path -ProtectedFromAccidentalDeletion $true
            }
            "CreateGroup" { New-ADGroup -Name $step.Target -Path $groupOu -GroupScope Global -GroupCategory Security }
            "CreateUser" {
                # Created in the final OU and state, so a leaver is never briefly enabled
                New-ADUser -Name $step.Target -SamAccountName $step.Target -UserPrincipalName "$($step.Target)@$UpnSuffix" `
                    -GivenName $d.GivenName -Surname $d.Surname -DisplayName "$($d.GivenName) $($d.Surname)" `
                    -EmailAddress $d.Mail -Department $d.Department -Title $d.Title `
                    -Path (ConvertTo-OuDn $d.Ou $DomainDn) -AccountPassword $InitialPassword `
                    -ChangePasswordAtLogon $true -Enabled $d.Enabled
            }
            "MoveUser" { Get-ADUser $step.Target | Move-ADObject -TargetPath (ConvertTo-OuDn $d.Ou $DomainDn) }
            "EnableUser" { Enable-ADAccount -Identity $step.Target }
            "DisableUser" { Disable-ADAccount -Identity $step.Target }
            "AddMember" { Add-ADGroupMember -Identity $d.Group -Members $step.Target }
            "RemoveMember" { Remove-ADGroupMember -Identity $d.Group -Members $step.Target -Confirm:$false }
            "SetManager" {
                if ($d.Manager) { Set-ADUser -Identity $step.Target -Manager $d.Manager }
                else { Set-ADUser -Identity $step.Target -Clear manager }
            }
            default { throw "unknown plan action $($step.Action)" }
        }
    }
}

Export-ModuleMember -Function Get-LabDirectoryPlan, Get-LabDirectoryState, Invoke-LabDirectoryPlan, ConvertTo-OuDn, ConvertTo-OuPath
