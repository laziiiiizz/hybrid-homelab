BeforeAll {
    $script:InstallScript = "$PSScriptRoot/../ad/Install-Alloy.ps1"
    $script:GoodHash = "C78281A548650AFFD91774337BB86BE8090A554BD2FE8CD48B2FBD755D073BC8"

    # Stand-ins for Windows-only commands so the tests run on any OS
    function Get-Service { [CmdletBinding()] param([string]$Name) }
    function Restart-Service { param([string]$Name, [switch]$Force) }
    function Start-Process { param($FilePath, $ArgumentList, [switch]$Wait, [switch]$PassThru) }
    function Set-ItemProperty { param($Path, $Name, $Value, $Type) }

    function ConvertTo-Base64([string]$Text) { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Text)) }
    $script:Common = @{
        LokiAddress = "10.20.1.20"; ConfigBase64 = ConvertTo-Base64 "config"; PipelineBase64 = ConvertTo-Base64 "pipeline"
        StartTimeoutSeconds = 0
    }
}

Describe "Install-Alloy" {
    BeforeEach {
        $script:Registry = @{}
        $script:RegistryAtInstall = @{}
        $script:State = @{ Installed = $false }
        $script:Status = "Running"
        $script:Dir = Join-Path $TestDrive ([guid]::NewGuid())

        # Mocks run in the installer's script scope, so they read these without the script: prefix
        Mock Test-Path { [IO.File]::Exists($LiteralPath) }
        Mock Test-Path { $true } -ParameterFilter { "$Path" -like "HKLM:*" }
        Mock Get-ItemProperty { [pscustomobject]$Registry }
        Mock Set-ItemProperty { $Registry[$Name] = $Value }
        Mock Get-Service { if ($State.Installed) { [pscustomobject]@{ Name = "Alloy"; Status = $Status } } }
        Mock Restart-Service { }
        Mock Invoke-WebRequest { }
        Mock Get-FileHash { [pscustomobject]@{ Hash = $GoodHash } }
        Mock Remove-Item { }
        Mock Start-Process {
            foreach ($entry in $Registry.GetEnumerator()) { $RegistryAtInstall[$entry.Key] = $entry.Value }
            $State.Installed = $true
            [pscustomobject]@{ ExitCode = 0 }
        }
    }

    It "installs the pinned release silently" {
        & $InstallScript @Common -ConfigDir $Dir | Should -Be "Installed Alloy 1.23.0; logs go to 10.20.1.20."
        Should -Invoke Invoke-WebRequest -Times 1 -Exactly -ParameterFilter {
            $Uri -eq "https://github.com/grafana/alloy/releases/download/v1.23.0/alloy-installer-windows-amd64.exe"
        }
        Should -Invoke Start-Process -Times 1 -Exactly -ParameterFilter { $ArgumentList -eq "/S" }
    }

    It "sets the config and registry before the installer starts the service" {
        & $InstallScript @Common -ConfigDir $Dir
        $RegistryAtInstall["Arguments"][1] | Should -Be "$Dir\config.alloy"
        $RegistryAtInstall["Arguments"] | Should -Contain "--disable-reporting"
        $RegistryAtInstall["Environment"] | Should -Contain "HL_LOKI_PUSH_URL=http://10.20.1.20:3100/loki/api/v1/push"
        $RegistryAtInstall["Environment"] | Should -Contain "HL_ALLOY_PIPELINE=$Dir\hl_pipeline.alloy"
        [IO.File]::ReadAllText("$Dir\config.alloy") | Should -Be "config"
        [IO.File]::ReadAllText("$Dir\hl_pipeline.alloy") | Should -Be "pipeline"
    }

    It "sets every environment variable the config reads" {
        & $InstallScript @Common -ConfigDir $Dir
        $text = Get-Content -Raw "$PSScriptRoot/../monitoring/alloy/config.alloy"
        $wanted = [regex]::Matches($text, 'sys\.env\("(\w+)"\)') | ForEach-Object { $_.Groups[1].Value }
        $set = $Registry["Environment"] | ForEach-Object { $_.Split("=")[0] }
        $wanted | Should -Not -BeNullOrEmpty
        $wanted | Where-Object { $_ -notin $set } | Should -BeNullOrEmpty
    }

    It "refuses a tampered download and deletes it" {
        Mock Get-FileHash { [pscustomobject]@{ Hash = "00" * 32 } }
        { & $InstallScript @Common -ConfigDir $Dir } | Should -Throw "*SHA256*"
        Should -Invoke Start-Process -Times 0 -Exactly
        Should -Invoke Remove-Item -Times 1 -Exactly
    }

    It "stops when the installer fails" {
        Mock Start-Process { [pscustomobject]@{ ExitCode = 2 } }
        { & $InstallScript @Common -ConfigDir $Dir } | Should -Throw "*exit code 2*"
    }

    It "fails when the service does not run after the install" {
        $script:Status = "Stopped"
        { & $InstallScript @Common -ConfigDir $Dir } | Should -Throw "*did not start*"
    }

    It "changes nothing on a second run" {
        & $InstallScript @Common -ConfigDir $Dir
        & $InstallScript @Common -ConfigDir $Dir | Should -Be "Alloy is already running with this config."
        Should -Invoke Start-Process -Times 1 -Exactly
        Should -Invoke Restart-Service -Times 0 -Exactly
    }

    It "restarts the service when only the pipeline changed" {
        & $InstallScript @Common -ConfigDir $Dir
        $changed = $Common.Clone()
        $changed.PipelineBase64 = ConvertTo-Base64 "new pipeline"
        & $InstallScript @changed -ConfigDir $Dir | Should -Be "Updated the Alloy config; logs go to 10.20.1.20."
        [IO.File]::ReadAllText("$Dir\hl_pipeline.alloy") | Should -Be "new pipeline"
        Should -Invoke Restart-Service -Times 1 -Exactly
        Should -Invoke Start-Process -Times 1 -Exactly
    }

    It "refuses a Loki address that is not an IPv4 address" {
        $bad = $Common.Clone()
        $bad.LokiAddress = "example.com"
        { & $InstallScript @bad -ConfigDir $Dir } | Should -Throw
    }
}
