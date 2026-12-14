BeforeAll {
    $script:DnsScript = "$PSScriptRoot/../ad/Set-LabDns.ps1"

    # Stand-ins for Windows Server cmdlets so the tests run on any OS
    function Resolve-DnsName { param($Name, $Type, $Server, [switch]$DnsOnly) }
    function Get-DnsServerZone { param($Name) }
    function Add-DnsServerPrimaryZone { param($NetworkId, $ReplicationScope) }
    function Get-DnsServerResourceRecord { param($ZoneName, $Name, $RRType) }
    function Add-DnsServerResourceRecordPtr { param($ZoneName, $Name, $PtrDomainName) }

    function Invoke-SetDns {
        & $DnsScript -DomainName "corp.lab" -DcHostName "dc01" -DcIp "10.20.1.10" -TimeoutSeconds 2 -PollSeconds 0
    }
}

Describe "Set-LabDns on a fresh domain controller" {
    BeforeAll {
        Mock Resolve-DnsName { [pscustomobject]@{ NameTarget = "dc01.corp.lab" } }
        Mock Get-DnsServerZone { $null }
        Mock Add-DnsServerPrimaryZone { }
        Mock Get-DnsServerResourceRecord { $null }
        Mock Add-DnsServerResourceRecordPtr { }
        $script:Output = Invoke-SetDns
    }

    It "checks the domain controller SRV record on the local DNS server" {
        Should -Invoke Resolve-DnsName -Scope Describe -ParameterFilter {
            $Name -eq "_ldap._tcp.dc._msdcs.corp.lab" -and $Type -eq "SRV" -and $Server -eq "127.0.0.1"
        }
    }

    It "creates the reverse zone for the DC's /24, replicated forest-wide" {
        Should -Invoke Add-DnsServerPrimaryZone -Scope Describe -Times 1 -Exactly -ParameterFilter {
            $NetworkId -eq "10.20.1.0/24" -and $ReplicationScope -eq "Forest"
        }
    }

    It "adds the DC's PTR record" {
        Should -Invoke Add-DnsServerResourceRecordPtr -Scope Describe -Times 1 -Exactly -ParameterFilter {
            $ZoneName -eq "1.20.10.in-addr.arpa" -and $Name -eq "10" -and $PtrDomainName -eq "dc01.corp.lab."
        }
    }

    It "reports what it did" {
        ($Output -join "`n") | Should -Match "Created reverse zone 1\.20\.10\.in-addr\.arpa"
    }
}

Describe "Set-LabDns when the zone and PTR already exist" {
    BeforeAll {
        Mock Resolve-DnsName { [pscustomobject]@{ NameTarget = "dc01.corp.lab" } }
        Mock Get-DnsServerZone { [pscustomobject]@{ ZoneName = "1.20.10.in-addr.arpa" } }
        Mock Add-DnsServerPrimaryZone { }
        Mock Get-DnsServerResourceRecord { [pscustomobject]@{ HostName = "10" } }
        Mock Add-DnsServerResourceRecordPtr { }
        Invoke-SetDns
    }

    It "changes nothing" {
        Should -Invoke Add-DnsServerPrimaryZone -Scope Describe -Times 0 -Exactly
        Should -Invoke Add-DnsServerResourceRecordPtr -Scope Describe -Times 0 -Exactly
    }
}

Describe "Set-LabDns before AD DNS answers" {
    BeforeAll {
        Mock Resolve-DnsName { throw "DNS name does not exist" }
        Mock Get-DnsServerZone { $null }
        Mock Add-DnsServerPrimaryZone { }
        Mock Get-DnsServerResourceRecord { $null }
        Mock Add-DnsServerResourceRecordPtr { }
    }

    It "fails after the timeout instead of reporting success" {
        { Invoke-SetDns } | Should -Throw "*not ready*"
    }

    It "touches no zones" {
        try { Invoke-SetDns } catch { $null = $_ }
        Should -Invoke Add-DnsServerPrimaryZone -Times 0 -Exactly
        Should -Invoke Add-DnsServerResourceRecordPtr -Times 0 -Exactly
    }
}
