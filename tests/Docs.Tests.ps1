BeforeAll {
    $script:RepoRoot = Split-Path $PSScriptRoot -Parent
    $script:DocsRoot = Join-Path $script:RepoRoot "docs"
    $script:DocumentPath = if ($env:SYSTEMS_ENGINEERING_DOC_OVERRIDE) {
        $env:SYSTEMS_ENGINEERING_DOC_OVERRIDE
    } else {
        Join-Path $script:DocsRoot "systems-engineering.md"
    }
    $script:DocumentLines = Get-Content -LiteralPath $script:DocumentPath
    $script:TableHeader = $script:DocumentLines | Where-Object { $_ -match '^\|\s*ID\s*\|' } | Select-Object -First 1
    $script:Headers = @($script:TableHeader.Trim().Trim('|').Split('|') | ForEach-Object { $_.Trim() })
    $script:VerifiedIndex = [Array]::IndexOf($script:Headers, "Verified by")
    $script:RequirementRows = @(
        foreach ($line in $script:DocumentLines | Where-Object { $_ -match '^\|\s*R-\d{2}\s*\|' }) {
            $cells = @($line.Trim().Trim('|').Split('|') | ForEach-Object { $_.Trim() })
            [pscustomobject]@{ Id = $cells[0]; Verified = $cells[$script:VerifiedIndex] }
        }
    )
}

Describe "Systems engineering page evidence" {
    It "links only to existing relative files" {
        $links = [regex]::Matches((Get-Content -LiteralPath $script:DocumentPath -Raw), '\[[^\]]+\]\(([^)]+)\)')
        foreach ($link in $links) {
            $target = $link.Groups[1].Value
            if ($target -match '^https?://' -or $target.StartsWith('#')) { continue }
            $path = ($target -split '#', 2)[0]
            if (-not $path) { continue }
            $resolved = [IO.Path]::GetFullPath((Join-Path $script:DocsRoot $path))
            Test-Path -LiteralPath $resolved | Should -Be $true
        }
    }

    It "uses each requirement ID only once" {
        $ids = @($script:RequirementRows | ForEach-Object { $_.Id })
        @($ids | Select-Object -Unique).Count | Should -Be $ids.Count
    }

    It "links evidence in every Verified by cell" {
        $script:VerifiedIndex | Should -BeGreaterOrEqual 0
        $script:RequirementRows.Count | Should -BeGreaterThan 0
        foreach ($row in $script:RequirementRows) {
            [regex]::IsMatch($row.Verified, '\[[^\]]+\]\([^)]+\)') | Should -Be $true
        }
    }

    It "uses quoted It and run names found in their linked files" {
        foreach ($row in $script:RequirementRows) {
            $names = [regex]::Matches($row.Verified, '(?:It|run)\s+"([^"]+)"')
            $links = [regex]::Matches($row.Verified, '\[[^\]]+\]\(([^)]+)\)')
            $contents = @(
                foreach ($link in $links) {
                    $target = ($link.Groups[1].Value -split '#', 2)[0]
                    if ($target -and $target -notmatch '^https?://') {
                        $path = [IO.Path]::GetFullPath((Join-Path $script:DocsRoot $target))
                        if (Test-Path -LiteralPath $path -PathType Leaf) { Get-Content -LiteralPath $path -Raw }
                    }
                }
            ) -join [Environment]::NewLine
            foreach ($name in $names) {
                $contents.Contains($name.Groups[1].Value) | Should -Be $true
            }
        }
    }
}
