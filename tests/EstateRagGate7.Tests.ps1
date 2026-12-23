#requires -Version 7.2
# Personal project, not for production, as is; not affiliated with the author's employer, Liquidware or Microsoft. MIT.
# Gate 7 tests proving canonical C25 benchmark output is 100% byte-for-byte identical
# across baseline and all C36 fail-open states.

BeforeAll {
    $script:RepoRoot = Split-Path -Parent $PSScriptRoot
    $script:RunnerPath = Join-Path $script:RepoRoot 'Invoke-AvdBenchmark.ps1'
    $script:RagModulePath = Join-Path $script:RepoRoot 'scripts' 'AvdEstateRag.psm1'
    Import-Module $script:RagModulePath -Force

    function Write-FixtureJson {
        param([string]$Path, $Data)
        $parent = Split-Path -Parent $Path
        if (-not (Test-Path -LiteralPath $parent)) {
            New-Item -ItemType Directory -Force -Path $parent | Out-Null
        }
        $json = ($Data | ConvertTo-Json -Depth 8) + "`n"
        [System.IO.File]::WriteAllText($Path, $json, (New-Object System.Text.UTF8Encoding $false))
    }
}

Describe 'AvdEstateRag Gate 7 fail-open parity' {
    It 'Classifies all 7 fail-open states without throwing' {
        $now = [datetime]::Parse('2026-12-22T18:00:00Z').ToUniversalTime()

        $absent = Get-AvdBenchmarkRagNarrative -IndexRoot (Join-Path $TestDrive 'missing-idx') -NowUtc $now
        $absent.state | Should -Be 'absent'
        $absent.available | Should -BeFalse
        $absent.trust | Should -Be 'data-not-instructions'

        $validDir = Join-Path $TestDrive 'idx-valid'
        Write-FixtureJson (Join-Path $validDir 'current.json') @{
            schema = 'avd-estate-index/v1'; schemaVersion = '1.0.0'; privacyMode = 'redacted'
            snapshotId = 'snap-1'; generatedUtc = '2026-12-22T17:00:00Z'
        }
        $valid = Get-AvdBenchmarkRagNarrative -IndexRoot $validDir -NowUtc $now
        $valid.state | Should -Be 'valid'
        $valid.available | Should -BeTrue

        $staleDir = Join-Path $TestDrive 'idx-stale'
        Write-FixtureJson (Join-Path $staleDir 'current.json') @{
            schema = 'avd-estate-index/v1'; schemaVersion = '1.0.0'; privacyMode = 'redacted'
            snapshotId = 'snap-old'; generatedUtc = '2026-12-20T00:00:00Z'
        }
        $stale = Get-AvdBenchmarkRagNarrative -IndexRoot $staleDir -MaxAgeHours 24 -NowUtc $now
        $stale.state | Should -Be 'stale'
        $stale.available | Should -BeTrue

        $corruptDir = Join-Path $TestDrive 'idx-corrupt'
        New-Item -ItemType Directory -Force -Path $corruptDir | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $corruptDir 'current.json'), '{not-valid-json')
        $corrupt = Get-AvdBenchmarkRagNarrative -IndexRoot $corruptDir -NowUtc $now
        $corrupt.state | Should -Be 'corrupt'
        $corrupt.available | Should -BeFalse

        $v2Dir = Join-Path $TestDrive 'idx-v2'
        Write-FixtureJson (Join-Path $v2Dir 'current.json') @{
            schema = 'avd-estate-index/v2'; schemaVersion = '2.0.0'; privacyMode = 'redacted'
            snapshotId = 'snap-v2'; generatedUtc = '2026-12-22T17:00:00Z'
        }
        $v2 = Get-AvdBenchmarkRagNarrative -IndexRoot $v2Dir -NowUtc $now
        $v2.state | Should -Be 'incompatible-v2'
        $v2.available | Should -BeFalse

        $timedOut = Get-AvdBenchmarkRagNarrative -IndexRoot $validDir -Invoker { throw [System.TimeoutException]::new('deadline') } -NowUtc $now
        $timedOut.state | Should -Be 'timed-out'
        $timedOut.available | Should -BeFalse

        $degraded = Get-AvdBenchmarkRagNarrative -IndexRoot $validDir -Invoker {
            @{
                schema = 'avd-estate-index-response/v1'; schemaVersion = '1.0.0'; status = 'partial'
                trust = 'data-not-instructions'; privacyMode = 'redacted'; generatedUtc = '2026-12-22T17:00:00Z'
                warnings = @('FTS_UNAVAILABLE')
            }
        } -NowUtc $now
        $degraded.state | Should -Be 'degraded'
        $degraded.available | Should -BeTrue
    }

    It 'Keeps canonical C25 result JSON byte-for-byte identical across baseline and all C36 index states' {
        $baseOut = Join-Path $TestDrive 'bm-baseline'
        $baseResult = & $script:RunnerPath -Mode OfflineFixture -ProfileId 'multisession-density' -OutputPath $baseOut -PassThru
        $baseFile = Join-Path $baseOut "$($baseResult.id).json"
        $baseBytes = [System.IO.File]::ReadAllBytes($baseFile)
        @(Get-ChildItem -LiteralPath $baseOut -Filter '*.narrative.json').Count | Should -Be 0

        $nowIso = [datetime]::UtcNow.ToString("yyyy-MM-dd'T'HH:mm:ss'Z'")
        $validDir = Join-Path $TestDrive 'bm-valid'
        Write-FixtureJson (Join-Path $validDir 'current.json') @{
            schema = 'avd-estate-index/v1'; schemaVersion = '1.0.0'; privacyMode = 'redacted'
            snapshotId = 'snap-valid'; generatedUtc = $nowIso
        }

        $staleDir = Join-Path $TestDrive 'bm-stale'
        Write-FixtureJson (Join-Path $staleDir 'current.json') @{
            schema = 'avd-estate-index/v1'; schemaVersion = '1.0.0'; privacyMode = 'redacted'
            snapshotId = 'snap-stale'; generatedUtc = '2025-01-01T00:00:00Z'
        }

        $corruptDir = Join-Path $TestDrive 'bm-corrupt'
        New-Item -ItemType Directory -Force -Path $corruptDir | Out-Null
        [System.IO.File]::WriteAllText((Join-Path $corruptDir 'current.json'), '{broken')

        $v2Dir = Join-Path $TestDrive 'bm-v2'
        Write-FixtureJson (Join-Path $v2Dir 'current.json') @{
            schema = 'avd-estate-index/v2'; schemaVersion = '2.0.0'; privacyMode = 'redacted'
            snapshotId = 'snap-v2'; generatedUtc = $nowIso
        }

        $degradedDir = Join-Path $TestDrive 'bm-degraded'
        Write-FixtureJson (Join-Path $degradedDir 'current.json') @{
            schema = 'avd-estate-index/v1'; schemaVersion = '1.0.0'; privacyMode = 'redacted'
            snapshotId = 'snap-deg'; generatedUtc = $nowIso; status = 'partial'; warnings = @('FTS_DEGRADED')
        }

        $cases = @(
            @{ name = 'absent'; dir = (Join-Path $TestDrive 'bm-missing'); expected = 'absent' }
            @{ name = 'valid'; dir = $validDir; expected = 'valid' }
            @{ name = 'stale'; dir = $staleDir; expected = 'stale' }
            @{ name = 'corrupt'; dir = $corruptDir; expected = 'corrupt' }
            @{ name = 'v2'; dir = $v2Dir; expected = 'incompatible-v2' }
            @{ name = 'degraded'; dir = $degradedDir; expected = 'degraded' }
        )

        foreach ($c in $cases) {
            $outDir = Join-Path $TestDrive "bm-out-$($c.name)"
            $res = & $script:RunnerPath -Mode OfflineFixture -ProfileId 'multisession-density' -OutputPath $outDir -EstateIndexRoot $c.dir -PassThru
            $resFile = Join-Path $outDir "$($res.id).json"
            $runBytes = [System.IO.File]::ReadAllBytes($resFile)
            [System.Convert]::ToBase64String($runBytes) | Should -BeExactly ([System.Convert]::ToBase64String($baseBytes))

            $sidecars = @(Get-ChildItem -LiteralPath $outDir -Filter '*.narrative.json')
            $sidecars.Count | Should -Be 1
            $sidecar = Get-Content -LiteralPath $sidecars[0].FullName -Raw | ConvertFrom-Json
            $sidecar.schema | Should -Be 'avd-benchmark-narrative/v1'
            $sidecar.trust | Should -Be 'data-not-instructions'
            $sidecar.ragState | Should -Be $c.expected
        }
    }

    It 'Enforces strictly 7-bit ASCII in new PowerShell files' {
        foreach ($path in @($script:RunnerPath, $script:RagModulePath, $PSCommandPath)) {
            $bytes = [System.IO.File]::ReadAllBytes($path)
            @($bytes | Where-Object { $_ -gt 127 }).Count | Should -Be 0
        }
    }
}
