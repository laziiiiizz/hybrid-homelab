BeforeAll {
    $script:InstallScript = "$PSScriptRoot/../ad/Install-WindowsExporter.ps1"
    $script:GoodHash = "03978be4ba62fcc3577e8c30e7dedc6f97fdae0dc2d65cd09aba5b1db8b26719"

    # Stand-ins for Windows-only commands so the tests run on any OS
    function Get-Service { [CmdletBinding()] param([string]$Name) }
    function Start-Process { param($FilePath, $ArgumentList, [switch]$Wait, [switch]$PassThru) }
}

Describe "Install-WindowsExporter on a DC without it" {
    BeforeAll {
        # Not installed at first; running once msiexec has finished
        Mock Get-Service { $null }
        Mock Get-Service { [pscustomobject]@{ Name = "windows_exporter"; Status = "Running" } } -ParameterFilter { $script:Installed }
        Mock Start-Process { $script:Installed = $true; [pscustomobject]@{ ExitCode = 0 } }
        $script:Installed = $false
        Mock Invoke-WebRequest { }
        Mock Get-FileHash { [pscustomobject]@{ Hash = $GoodHash.ToUpper() } }
        Mock Remove-Item { }
        $script:Output = & $InstallScript -AllowFrom "10.20.1.20" -StartTimeoutSeconds 0
    }

    It "downloads the pinned release" {
        Should -Invoke Invoke-WebRequest -Times 1 -Exactly -Scope Describe -ParameterFilter {
            $Uri -eq "https://github.com/prometheus-community/windows_exporter/releases/download/v0.32.2/windows_exporter-0.32.2-amd64.msi"
        }
    }

    It "opens the port only to the monitoring server and collects services and disks" {
        Should -Invoke Start-Process -Times 1 -Exactly -Scope Describe -ParameterFilter {
            $FilePath -eq "msiexec.exe" -and $ArgumentList -match "REMOTE_ADDR=10\.20\.1\.20" -and
            $ArgumentList -match "ADDLOCAL=FirewallException" -and $ArgumentList -match "ENABLED_COLLECTORS=\S*service" -and
            $ArgumentList -match "ENABLED_COLLECTORS=\S*logical_disk" -and $ArgumentList -match "/qn" -and
            $ArgumentList -notmatch "ENABLED_COLLECTORS=\S*\bcs\b"
        }
    }

    It "says what it installed" {
        $Output | Should -Be "Installed windows_exporter 0.32.2; port 9182 open to 10.20.1.20."
    }
}

Describe "Install-WindowsExporter with a tampered download" {
    It "refuses to install and deletes the file" {
        Mock Get-Service { $null }
        Mock Invoke-WebRequest { }
        Mock Get-FileHash { [pscustomobject]@{ Hash = "00" * 32 } }
        Mock Start-Process { [pscustomobject]@{ ExitCode = 0 } }
        Mock Remove-Item { }

        { & $InstallScript -AllowFrom "10.20.1.20" } | Should -Throw "*SHA256*"
        Should -Invoke Start-Process -Times 0 -Exactly
        Should -Invoke Remove-Item -Times 1
    }
}

Describe "Install-WindowsExporter when msiexec fails" {
    It "stops instead of reporting success" {
        Mock Get-Service { $null }
        Mock Invoke-WebRequest { }
        Mock Get-FileHash { [pscustomobject]@{ Hash = $GoodHash } }
        Mock Start-Process { [pscustomobject]@{ ExitCode = 1603 } }
        Mock Remove-Item { }

        { & $InstallScript -AllowFrom "10.20.1.20" } | Should -Throw "*1603*"
    }
}

Describe "Install-WindowsExporter when the service does not start" {
    It "fails instead of reporting an install that is not running" {
        Mock Get-Service { $null }
        Mock Get-Service { [pscustomobject]@{ Name = "windows_exporter"; Status = "Stopped" } } -ParameterFilter { $script:Installed }
        Mock Start-Process { $script:Installed = $true; [pscustomobject]@{ ExitCode = 0 } }
        $script:Installed = $false
        Mock Invoke-WebRequest { }
        Mock Get-FileHash { [pscustomobject]@{ Hash = $GoodHash } }
        Mock Remove-Item { }

        { & $InstallScript -AllowFrom "10.20.1.20" -StartTimeoutSeconds 0 } | Should -Throw "*did not start*"
    }
}

Describe "Install-WindowsExporter when it is installed but stopped" {
    It "fails and points at the log instead of reinstalling" {
        Mock Get-Service { [pscustomobject]@{ Name = "windows_exporter"; Status = "Stopped" } }
        Mock Invoke-WebRequest { }

        { & $InstallScript -AllowFrom "10.20.1.20" } | Should -Throw "*Application log*"
        Should -Invoke Invoke-WebRequest -Times 0 -Exactly
    }
}

Describe "Install-WindowsExporter when it already runs" {
    It "downloads nothing" {
        Mock Get-Service { [pscustomobject]@{ Name = "windows_exporter"; Status = "Running" } }
        Mock Invoke-WebRequest { }
        Mock Start-Process { }

        & $InstallScript -AllowFrom "10.20.1.20" | Should -Be "windows_exporter is already running."
        Should -Invoke Invoke-WebRequest -Times 0 -Exactly
    }
}

Describe "Install-WindowsExporter input checks" {
    It "refuses an allow list that is not an IPv4 address" {
        { & $InstallScript -AllowFrom "any" } | Should -Throw
    }
}
