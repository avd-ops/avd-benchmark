Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

BeforeAll {
    $repoRoot = Split-Path -Parent $PSScriptRoot
    Import-Module (Join-Path $repoRoot 'scripts' 'AvdBenchmarkV2.psm1') -Force
    $script:RepoRoot = $repoRoot
}

Describe 'Test-AvdV2ScratchSubpath' {
    It 'accepts safe relative scratch subpaths' {
        Test-AvdV2ScratchSubpath -Subpath 'avd-bench/run-01' | Should -BeTrue
        Test-AvdV2ScratchSubpath -Subpath 'sandbox.work_1' | Should -BeTrue
    }

    It 'rejects traversal, drive prefixes, UNC paths, and invalid characters' {
        Test-AvdV2ScratchSubpath -Subpath '' | Should -BeFalse
        Test-AvdV2ScratchSubpath -Subpath '..\escape' | Should -BeFalse
        Test-AvdV2ScratchSubpath -Subpath 'foo/../bar' | Should -BeFalse
        Test-AvdV2ScratchSubpath -Subpath 'C:\Temp\bench' | Should -BeFalse
        Test-AvdV2ScratchSubpath -Subpath '\\server\share' | Should -BeFalse
        Test-AvdV2ScratchSubpath -Subpath '/etc/passwd' | Should -BeFalse
        Test-AvdV2ScratchSubpath -Subpath 'bad space/dir' | Should -BeFalse
        Test-AvdV2ScratchSubpath -Subpath ('a' * 65) | Should -BeFalse
    }
}

Describe 'Test-AvdV2ManifestPath' {
    It 'accepts 67-char .NET 11 manifest paths while rejecting over-128-char and unsafe paths' {
        Test-AvdV2ManifestPath -RelativePath 'twin/Microsoft.Extensions.Diagnostics.HealthChecks.Abstractions.dll' | Should -BeTrue
        Test-AvdV2ManifestPath -RelativePath ('a' * 128) | Should -BeTrue
        Test-AvdV2ManifestPath -RelativePath ('a' * 129) | Should -BeFalse
        Test-AvdV2ManifestPath -RelativePath '..\escape.dll' | Should -BeFalse
        Test-AvdV2ManifestPath -RelativePath 'twin/bad space.dll' | Should -BeFalse
    }
}

Describe 'Test-AvdV2ScenarioBundle & checked-in scenarios' {
    It 'validates all checked-in scenarios under scenarios/*.json' {
        $scenarioFiles = Get-ChildItem -Path (Join-Path $script:RepoRoot 'scenarios') -Filter '*.json'
        $scenarioFiles.Count | Should -BeGreaterOrEqual 2

        foreach ($file in $scenarioFiles) {
            $obj = Get-Content -Raw -Path $file.FullName | ConvertFrom-Json
            $result = Test-AvdV2ScenarioBundle -Scenario $obj
            $result.IsValid | Should -BeTrue -Because "scenario '$($file.Name)' failed: $($result.Errors -join '; ')"
        }
    }

    It 'rejects ambiguous endpoints, shell escape keys, multi-session drivers, and out-of-range caps' {
        $badScenario = [pscustomobject]@{
            schema          = 'avd-benchmark-scenario/v1'
            scenarioId      = 'bad-scenario'
            primaryEndpoint = 'edge or notepad'
            resourceCaps    = [pscustomobject]@{
                sessionsPerDriverVm = 2
                maxRetries          = 4
                maxSessions         = 999
                maxDriverVms        = 150
            }
            actionGraph     = @(
                [pscustomobject]@{
                    stepId         = 's1'
                    command        = 'powershell -c calc'
                    scratchSubpath = '..\bad'
                }
            )
            stateEvaluator  = [pscustomobject]@{
                assertions = @()
            }
        }

        $result = Test-AvdV2ScenarioBundle -Scenario $badScenario
        $result.IsValid | Should -BeFalse
        ($result.Errors -join ' ') | Should -Match 'Unsupported scenarioId'
        ($result.Errors -join ' ') | Should -Match 'primaryEndpoint'
        ($result.Errors -join ' ') | Should -Match 'sessionsPerDriverVm'
        ($result.Errors -join ' ') | Should -Match 'maxRetries'
        ($result.Errors -join ' ') | Should -Match 'maxSessions'
        ($result.Errors -join ' ') | Should -Match 'maxDriverVms'
        ($result.Errors -join ' ') | Should -Match 'script/command'
        ($result.Errors -join ' ') | Should -Match 'Unsafe scratchSubpath'
        ($result.Errors -join ' ') | Should -Match 'assertions'
    }
}

Describe 'Test-AvdV2ManifestProvenance' {
    It 'verifies clean file hashes and detects tampering and missing files' {
        $tempRoot = Join-Path ([IO.Path]::GetTempPath()) ("avd-v2-manifest-" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null
        try {
            $payloadPath = Join-Path $tempRoot 'payload.txt'
            Set-Content -Path $payloadPath -Value 'deterministic-payload' -NoNewline -Encoding UTF8
            $hash = (Get-FileHash -Path $payloadPath -Algorithm SHA256).Hash.ToLowerInvariant()

            $manifestPath = Join-Path $tempRoot 'manifest.sha256.json'
            @{
                files = @(
                    @{
                        path   = 'payload.txt'
                        sha256 = $hash
                    }
                )
            } | ConvertTo-Json -Depth 4 | Set-Content -Path $manifestPath -Encoding UTF8

            $ok = Test-AvdV2ManifestProvenance -RootPath $tempRoot -ManifestPath $manifestPath
            $ok.IsValid | Should -BeTrue

            Set-Content -Path $payloadPath -Value 'tampered-payload' -NoNewline -Encoding UTF8
            $tampered = Test-AvdV2ManifestProvenance -RootPath $tempRoot -ManifestPath $manifestPath
            $tampered.IsValid | Should -BeFalse
            $tampered.Errors[0] | Should -Match '^SHA-256 mismatch for payload\.txt'
        } finally {
            Remove-Item -Path $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

Describe 'Test-AvdV2GpuSku' {
    It 'accepts active C32 GPU and Ephemeral configurations' {
        $res = Test-AvdV2GpuSku `
            -VmSku 'Standard_NV8ads_V710_v5' `
            -GpuSku 'Standard_NV8ads_V710_v5' `
            -OsDiskType 'StandardSSD_LRS' `
            -DriverVmSku 'Standard_D4s_v5' `
            -SessionsPerHost 4
        $res.IsValid | Should -BeTrue

        $ephem = Test-AvdV2GpuSku `
            -VmSku 'Standard_D8ds_v5' `
            -OsDiskType 'Ephemeral' `
            -DriverVmSku 'Standard_NV4ads_V710_v5' `
            -SessionsPerHost 25
        $ephem.IsValid | Should -BeTrue

        $d4v6 = Test-AvdV2GpuSku -VmSku 'Standard_D8as_v6' -DriverVmSku 'Standard_D4as_v6' -SessionsPerHost 1
        $d4v6.IsValid | Should -BeTrue

        $d8v6 = Test-AvdV2GpuSku -VmSku 'Standard_D8as_v6' -DriverVmSku 'Standard_D8as_v6' -SessionsPerHost 1
        $d8v6.IsValid | Should -BeTrue
    }

    It 'rejects retired NVv4/NVv3 SKUs, Ephemeral on D8as_v5, invalid driver SKUs, and >25 NVIDIA GRID sessions without MultiHostTopology' {
        $retired = Test-AvdV2GpuSku -VmSku 'Standard_NV4as_v4'
        $retired.IsValid | Should -BeFalse
        ($retired.Errors -join ' ') | Should -Match 'Retired GPU SKU is disallowed'

        $badEphem = Test-AvdV2GpuSku -VmSku 'Standard_D8as_v5' -OsDiskType 'Ephemeral'
        $badEphem.IsValid | Should -BeFalse
        ($badEphem.Errors -join ' ') | Should -Match 'Ephemeral OS disk requires'

        $badDriver = Test-AvdV2GpuSku -VmSku 'Standard_D8s_v5' -DriverVmSku 'Standard_B2s'
        $badDriver.IsValid | Should -BeFalse
        ($badDriver.Errors -join ' ') | Should -Match 'not an approved driver SKU'

        $crossRoleDriver = Test-AvdV2GpuSku -VmSku 'Standard_D8as_v6' -DriverVmSku 'Standard_D2as_v6'
        $crossRoleDriver.IsValid | Should -BeFalse
        ($crossRoleDriver.Errors -join ' ') | Should -Match 'not an approved driver SKU'

        $gridCap = Test-AvdV2GpuSku -VmSku 'Standard_NV6ads_A10_v5' -GpuSku 'Standard_NV6ads_A10_v5' -SessionsPerHost 26
        $gridCap.IsValid | Should -BeFalse
        ($gridCap.Errors -join ' ') | Should -Match '25-session GRID cap'

        $gridMultiHost = Test-AvdV2GpuSku -VmSku 'Standard_NV6ads_A10_v5' -GpuSku 'Standard_NV6ads_A10_v5' -SessionsPerHost 26 -MultiHostTopology
        $gridMultiHost.IsValid | Should -BeTrue
    }
}

Describe 'Get-AvdV2LatencyDecomposition & Keyed Beacon' {
    It 'decomposes L_glass, L_guest, L_wire and invalidates excessive drift or half-RTT uncertainty' {
        $good = Get-AvdV2LatencyDecomposition `
            -DriverInputMs 1000.0 `
            -DriverGlassMs 1065.5 `
            -GuestRecvMs 1020.0 `
            -GuestReadyMs 1042.5 `
            -PreCalibrationOffsetMs 1.2 `
            -PostCalibrationOffsetMs 2.7 `
            -RunDurationMinutes 5.0 `
            -HalfRttUncertaintyMs 4.5

        $good.LGlassMs | Should -Be 65.5
        $good.LGuestMs | Should -Be 22.5
        $good.LWireMs | Should -Be 43.0
        $good.DriftRateMsPerMin | Should -Be 0.3
        $good.ClockDriftValid | Should -BeTrue
        $good.WireAttributionValid | Should -BeTrue

        $highRtt = Get-AvdV2LatencyDecomposition `
            -DriverInputMs 1000.0 -DriverGlassMs 1080.0 `
            -GuestRecvMs 1020.0 -GuestReadyMs 1040.0 `
            -PreCalibrationOffsetMs 1.0 -PostCalibrationOffsetMs 2.0 `
            -RunDurationMinutes 5.0 -HalfRttUncertaintyMs 16.0
        $highRtt.ClockDriftValid | Should -BeTrue
        $highRtt.WireAttributionValid | Should -BeFalse

        $normalSkew = Get-AvdV2LatencyDecomposition `
            -DriverInputMs 1000.0 -DriverGlassMs 1080.0 `
            -GuestRecvMs 1020.0 -GuestReadyMs 1040.0 `
            -PreCalibrationOffsetMs 0.0 -PostCalibrationOffsetMs 10.0 `
            -RunDurationMinutes 5.0 -HalfRttUncertaintyMs 2.0
        $normalSkew.DriftRateMsPerMin | Should -Be 2.0
        $normalSkew.ClockDriftValid | Should -BeTrue
        $normalSkew.WireAttributionValid | Should -BeTrue

        $highDrift = Get-AvdV2LatencyDecomposition `
            -DriverInputMs 1000.0 -DriverGlassMs 1080.0 `
            -GuestRecvMs 1020.0 -GuestReadyMs 1040.0 `
            -PreCalibrationOffsetMs 0.0 -PostCalibrationOffsetMs 35.0 `
            -RunDurationMinutes 5.0 -HalfRttUncertaintyMs 2.0
        $highDrift.ClockDriftValid | Should -BeFalse
        $highDrift.WireAttributionValid | Should -BeFalse
    }

    It 'verifies keyed beacon HMAC tags and rejects tampering or non-monotonic stepSeq' {
        $key = [byte[]](1..32)
        $tag = New-AvdV2KeyedBeaconTag -SessionKey $key -StepSeq 3 -PhaseFlag 'READY'
        $tag.KeyedMacTag.Length | Should -Be 16

        Test-AvdV2KeyedBeaconTag -SessionKey $key -StepSeq 3 -PhaseFlag 'READY' -KeyedMacTag $tag.KeyedMacTag -PreviousStepSeq 2 | Should -BeTrue
        Test-AvdV2KeyedBeaconTag -SessionKey $key -StepSeq 3 -PhaseFlag 'READY' -KeyedMacTag $tag.KeyedMacTag -PreviousStepSeq 3 | Should -BeFalse
        Test-AvdV2KeyedBeaconTag -SessionKey $key -StepSeq 3 -PhaseFlag 'START' -KeyedMacTag $tag.KeyedMacTag -PreviousStepSeq 2 | Should -BeFalse
        Test-AvdV2KeyedBeaconTag -SessionKey $key -StepSeq 3 -PhaseFlag 'READY' -KeyedMacTag ('0' * 16) -PreviousStepSeq 2 | Should -BeFalse
    }
}

Describe 'Test-AvdV2RunValidity' {
    It 'enforces 30s driver saturation, drift, downgrade, and circuit-breaker gates' {
        $clean = Test-AvdV2RunValidity -ExperimentMode 'FixedDensityAB' -DriverVmSku 'Standard_D4s_v5' `
            -DriverCpuPct 40 -DriverAvailMemoryMiB 8192 -DriverEgressMbps 100 -SustainedSeconds 35
        $clean.Status | Should -Be 'valid'
        $clean.CircuitBreakerTripped | Should -BeFalse

        $saturated = Test-AvdV2RunValidity -ExperimentMode 'FixedDensityAB' -DriverVmSku 'Standard_NV4ads_V710_v5' `
            -DriverCpuPct 85 -DriverGpuDecodePct 90 -DriverAvailMemoryMiB 1024 -DriverEgressMbps 3300 `
            -SustainedSeconds 30 -SutDiskUtilPct 99 -DriftRateMsPerMin 6.5 -HalfRttUncertaintyMs 16 `
            -CpuCreditsDepleted $true -TransportDowngraded $true -EncoderDowngraded $true `
            -ScratchCleanVerified $false -ConsecutiveInvalidations 2

        $saturated.Status | Should -Be 'invalidated'
        $saturated.Reasons | Should -Contain 'driver-cpu-saturated'
        $saturated.Reasons | Should -Contain 'driver-gpu-decode-saturated'
        $saturated.Reasons | Should -Contain 'driver-memory-saturated'
        $saturated.Reasons | Should -Contain 'driver-egress-saturated'
        $saturated.Reasons | Should -Contain 'sut-storage-throttled'
        $saturated.Reasons | Should -Contain 'clock-drift-rate-exceeded'
        $saturated.Reasons | Should -Contain 'half-rtt-uncertainty-exceeded'
        $saturated.Reasons | Should -Contain 'sut-cpu-credits-depleted'
        $saturated.Reasons | Should -Contain 'unplanned-transport-downgrade'
        $saturated.Reasons | Should -Contain 'hardware-encoder-downgraded'
        $saturated.Reasons | Should -Contain 'cleanup-scratch-failed'
        $saturated.CircuitBreakerTripped | Should -BeTrue
        $saturated.BillingStopRequired | Should -BeTrue
    }

    It 'distinguishes RampToKnee storage saturation as StorageKneeReached and allows intentional TURN arms' {
        $ramp = Test-AvdV2RunValidity -ExperimentMode 'RampToKnee' -DriverVmSku 'Standard_D4s_v5' `
            -SustainedSeconds 30 -SutDiskUtilPct 99 -TransportDowngraded $true -IntentionalTurnArm $true
        $ramp.Status | Should -Be 'valid'
        $ramp.StorageKneeReached | Should -BeTrue
    }

    It 'enforces 12500 Mbps egress (G4) and 15 pct memory (G3) boundaries on Dasv6 driver SKUs' {
        # 80 pct of 12500 Mbps = 10000 Mbps
        $okEgress = Test-AvdV2RunValidity -ExperimentMode 'FixedDensityAB' -DriverVmSku 'Standard_D4as_v6' `
            -DriverCpuPct 40 -DriverAvailMemoryMiB 2458 -DriverEgressMbps 9999 -SustainedSeconds 30
        $okEgress.Status | Should -Be 'valid'

        $sub30Egress = Test-AvdV2RunValidity -ExperimentMode 'FixedDensityAB' -DriverVmSku 'Standard_D4as_v6' `
            -DriverCpuPct 40 -DriverAvailMemoryMiB 2458 -DriverEgressMbps 10000 -SustainedSeconds 29
        $sub30Egress.Status | Should -Be 'valid'

        $badEgress = Test-AvdV2RunValidity -ExperimentMode 'FixedDensityAB' -DriverVmSku 'Standard_D4as_v6' `
            -DriverCpuPct 40 -DriverAvailMemoryMiB 2458 -DriverEgressMbps 10000 -SustainedSeconds 30
        $badEgress.Status | Should -Be 'invalidated'
        $badEgress.Reasons | Should -Contain 'driver-egress-saturated'

        # 15 pct of 16 GiB (16384 MiB) = 2457.6 MiB
        $d4LowMem = Test-AvdV2RunValidity -ExperimentMode 'FixedDensityAB' -DriverVmSku 'Standard_D4as_v6' `
            -DriverCpuPct 40 -DriverAvailMemoryMiB 2457 -DriverEgressMbps 100 -SustainedSeconds 30
        $d4LowMem.Status | Should -Be 'invalidated'
        $d4LowMem.Reasons | Should -Contain 'driver-memory-saturated'

        # 15 pct of 32 GiB (32768 MiB) = 4915.2 MiB
        $d8OkMem = Test-AvdV2RunValidity -ExperimentMode 'FixedDensityAB' -DriverVmSku 'Standard_D8as_v6' `
            -DriverCpuPct 40 -DriverAvailMemoryMiB 4916 -DriverEgressMbps 9999 -SustainedSeconds 30
        $d8OkMem.Status | Should -Be 'valid'

        $d8LowMem = Test-AvdV2RunValidity -ExperimentMode 'FixedDensityAB' -DriverVmSku 'Standard_D8as_v6' `
            -DriverCpuPct 40 -DriverAvailMemoryMiB 4915 -DriverEgressMbps 100 -SustainedSeconds 30
        $d8LowMem.Status | Should -Be 'invalidated'
        $d8LowMem.Reasons | Should -Contain 'driver-memory-saturated'
    }
}

Describe 'Invoke-AvdV2StatisticalComparison' {
    It 'computes exact paired permutation p-value for N >= 6 and rejects N < 6' {
        $base = @(100.0, 102.0, 99.0, 101.0, 103.0, 98.0)
        $treat = @(70.0, 72.0, 69.0, 71.0, 73.0, 68.0)

        $res = Invoke-AvdV2StatisticalComparison -BaselineRuns $base -TreatmentRuns $treat -Design 'PairedPermutation'
        $res.RunsPerArm | Should -Be 6
        $res.MeanDifference | Should -Be ([double]-30.0)
        $res.PValue | Should -Be ([Math]::Round(2.0 / 64.0, 6))
        $res.OmittedTails.Count | Should -Be 0
        $res.SurvivorshipBlocked | Should -BeFalse

        { Invoke-AvdV2StatisticalComparison -BaselineRuns @(1, 2, 3, 4, 5) -TreatmentRuns @(1, 2, 3, 4, 5) } | Should -Throw '*N_runs >= 6*'
    }

    It 'computes WelchT effect sizes and applies >=1% tail censoring and <95% survivorship block' {
        $base = @(100.0, 104.0, 98.0, 102.0, 101.0, 99.0)
        $treat = @(80.0, 84.0, 78.0, 82.0, 81.0, 79.0)

        $res = Invoke-AvdV2StatisticalComparison -BaselineRuns $base -TreatmentRuns $treat -Design 'WelchT' `
            -BaselineTimeoutRatePct 1.2 -TreatmentCompletionRatePct 94.0
        $res.CliffsDelta | Should -Be ([double]-1.0)
        $res.HedgesG | Should -BeLessThan -2.0
        $res.OmittedTails | Should -Contain 'p95'
        $res.OmittedTails | Should -Contain 'p99'
        $res.SurvivorshipBlocked | Should -BeTrue
    }
}

Describe 'Protect-AvdV2RunRedaction & ConvertTo-AvdV2EstateProjection' {
    It 'passes sanitized records and flags all sensitive pattern classes' {
        $cleanObj = [pscustomobject]@{
            schema = 'euc-benchmark-run/v2'
            target = @{ platform = 'avd'; vmSku = 'Standard_NV8ads_V710_v5' }
        }
        (Protect-AvdV2RunRedaction -RunObject $cleanObj).Passed | Should -BeTrue

        $fakeGuid = @('11111111', '2222', '3333', '4444', '555555555555') -join '-'
        $fakeSid = @('S', '1', '5', '21', '100', '200', '300', '1001') -join '-'
        $fakeUpn = @('benchuser', 'contoso.com') -join '@'
        $fakeIp = @('192', '0', '2', '42') -join '.'
        $fakeUnc = '\\fs01\profiles\user'
        $fakeArm = '/subscriptions/' + $fakeGuid + '/resourceGroups/rg-bench'
        $fakeJwt = 'Bearer ' + ('a' * 20)

        $dirty = [pscustomobject]@{
            id               = $fakeGuid
            sid              = $fakeSid
            upn              = $fakeUpn
            ip               = $fakeIp
            unc              = $fakeUnc
            arm              = $fakeArm
            token            = $fakeJwt
            screenshotBase64 = 'AAAA'
        }
        $scan = Protect-AvdV2RunRedaction -RunObject $dirty
        $scan.Passed | Should -BeFalse
        $scan.Violations | Should -Contain 'guid'
        $scan.Violations | Should -Contain 'windows-sid'
        $scan.Violations | Should -Contain 'email-upn'
        $scan.Violations | Should -Contain 'ipv4'
        $scan.Violations | Should -Contain 'unc-or-share'
        $scan.Violations | Should -Contain 'azure-id'
        $scan.Violations | Should -Contain 'bearer-token'
        $scan.Violations | Should -Contain 'raw-media'
    }

    It 'enforces 7-QI estate band floors and builds ordered source: estate envelope' {
        $proj = ConvertTo-AvdV2EstateProjection `
            -VmSku 'Standard_NV8ads_V710_v5' `
            -OsImage 'Win11-24H2-AVD' `
            -ProfileStorageSku 'AzureFiles-Premium' `
            -ProfileAuth 'ADDS-Kerberos' `
            -NetworkEgress 'DirectInternet' `
            -SampleHostsBand '3-9' `
            -SampleSessionsBand '10-25'

        $proj.source | Should -Be 'estate'
        $proj.sampleHostsBand | Should -Be '3-9'
        $proj.sampleSessionsBand | Should -Be '10-25'

        {
            ConvertTo-AvdV2EstateProjection `
                -VmSku 'Standard_D4s_v5' -OsImage 'Win11-24H2-AVD' -ProfileStorageSku 'AzureFiles-Premium' `
                -ProfileAuth 'ADDS-Kerberos' -NetworkEgress 'DirectInternet' `
                -SampleHostsBand '1-2' -SampleSessionsBand '10-25'
        } | Should -Throw '*sampleHostsBand*'

        {
            ConvertTo-AvdV2EstateProjection `
                -VmSku 'Standard_D4s_v5' -OsImage 'Win11-24H2-AVD' -ProfileStorageSku 'AzureFiles-Premium' `
                -ProfileAuth 'ADDS-Kerberos' -NetworkEgress 'DirectInternet' `
                -SampleHostsBand '3-9' -SampleSessionsBand '3-9'
        } | Should -Throw '*sampleSessionsBand*'
    }
}

Describe 'Four-Cloud Profiles & FederalAVD Alignment (Decision 0052)' {
    It 'loads all four FederalAVD cloud profiles with accurate air-gap and Automated pool flags' {
        $comm = Get-AvdV2CloudProfile -Cloud 'commercial' -HostPoolManagement 'automated'
        $comm.azCloudName | Should -Be 'AzureCloud'
        $comm.airGapped | Should -BeFalse
        $comm.automatedHostPoolsSupported | Should -BeTrue

        $gov = Get-AvdV2CloudProfile -Cloud 'usgov'
        $gov.azCloudName | Should -Be 'AzureUSGovernment'
        $gov.airGapped | Should -BeFalse
        $gov.automatedHostPoolsSupported | Should -BeFalse

        $sec = Get-AvdV2CloudProfile -Cloud 'ussec'
        $sec.azCloudName | Should -Be 'USSEC'
        $sec.airGapped | Should -BeTrue

        $nat = Get-AvdV2CloudProfile -Cloud 'usnat'
        $nat.azCloudName | Should -Be 'USNat'
        $nat.airGapped | Should -BeTrue

        { Get-AvdV2CloudProfile -Cloud 'unknown-cloud' } | Should -Throw '*Unsupported cloud*'
        { Get-AvdV2CloudProfile -Cloud 'usgov' -HostPoolManagement 'automated' } | Should -Throw '*Commercial*'
        { Get-AvdV2CloudProfile -Cloud 'ussec' -HostPoolManagement 'automated' } | Should -Throw '*Commercial*'
    }

    It 'converts FederalAVD Standard and Automated handoffs across identities, Provisioned v2, and ANF' {
        $govHandoff = @{
            schema                         = 'avd-federalavd-handoff/v1'
            cloud                          = 'usgov'
            hostPoolManagement             = 'standard'
            poolType                       = 'pooled'
            identitySolution               = 'ActiveDirectoryDomainServices'
            fslogixContainerType           = 'ProfileOfficeContainer'
            fslogixStorageService          = 'AzureFiles'
            fslogixProfileStorageTier      = 'Premium'
            fslogixProfileBillingModel     = 'ProvisionedV2'
            fslogixProfileStorageRedundancy = 'ZRS'
            securityType                   = 'ConfidentialVM'
            diskEncryption                 = 'cvm-cmk'
            avdPublicNetworkAccess         = 'Disabled'
            monitoringTopology             = 'multi-subscription'
            amplsPrivateMonitoring         = $true
            stigBaseline                   = 'dod-stig'
            osOptimizer                    = 'federalavd-optimize'
            vmSku                          = 'Standard_D8ads_v5'
            osDiskType                     = 'Premium_LRS'
            airGapped                      = $false
        }
        $res = ConvertFrom-FederalAvdHandoff -Handoff $govHandoff
        $res.JoinType | Should -Be 'ad-domain-joined'
        $res.ProfileAuth | Should -Be 'ad-ds'
        $res.ProfileStorageSku | Should -Be 'PremiumV2_ZRS'
        $res.NetworkEgress | Should -Be 'private-link'
        $res.AllowOutOfBandVmLifecycle | Should -BeTrue
        $res.TargetAdapter.mode | Should -Be 'ExternalAttach'
        $res.TargetAdapter.multiSubscription.monitoringSeparate | Should -BeTrue
        $res.SecurityPosture.securityType | Should -Be 'ConfidentialVM'
        $res.SecurityPosture.stigBaseline | Should -Be 'dod-stig'
        $res.Middleware.fslogixContainerMode | Should -Be 'ProfileOfficeContainer'

        $autoHandoff = @{
            schema                         = 'avd-federalavd-handoff/v1'
            cloud                          = 'commercial'
            hostPoolManagement             = 'automated'
            poolType                       = 'pooled'
            identitySolution               = 'EntraKerberos-CloudOnly'
            fslogixContainerType           = 'CloudCacheProfileContainer'
            fslogixStorageService          = 'AzureNetAppFiles'
            fslogixNetAppServiceLevel      = 'Premium'
            securityType                   = 'TrustedLaunch'
            diskEncryption                 = 'pmk-and-cmk'
            avdPublicNetworkAccess         = 'EnabledForClientsOnly'
            monitoringTopology             = 'single-subscription'
            amplsPrivateMonitoring         = $false
            stigBaseline                   = 'none'
            osOptimizer                    = 'avd-ops-reviewed-v1'
            vmSku                          = 'Standard_E4s_v5'
            osDiskType                     = 'Premium_LRS'
            airGapped                      = $false
        }
        $autoRes = ConvertFrom-FederalAvdHandoff -Handoff $autoHandoff
        $autoRes.ProfileStorageSku | Should -Be 'ANF_Premium'
        $autoRes.AutomatedPoolPolicySafe | Should -BeTrue
        $autoRes.AllowOutOfBandVmLifecycle | Should -BeFalse
        $autoRes.AllowDirectRunCommand | Should -BeFalse
        $autoRes.Middleware.appDelivery | Should -Be 'vm-applications'
        $autoRes.TargetAdapter.degradedNonSystemSupported | Should -BeTrue

        $hybridHandoff = $autoHandoff.Clone()
        $hybridHandoff.hostPoolManagement = 'standard'
        $hybridHandoff.identitySolution = 'EntraKerberos-Hybrid'
        (ConvertFrom-FederalAvdHandoff -Handoff $hybridHandoff).JoinType | Should -Be 'hybrid-entra-joined'

        $edsHandoff = $hybridHandoff.Clone()
        $edsHandoff.identitySolution = 'EntraDomainServices'
        (ConvertFrom-FederalAvdHandoff -Handoff $edsHandoff).ProfileAuth | Should -Be 'entra-ds'

        $keyHandoff = $hybridHandoff.Clone()
        $keyHandoff.identitySolution = 'EntraId'
        (ConvertFrom-FederalAvdHandoff -Handoff $keyHandoff).ProfileAuthDetail | Should -Be 'storage-key'
    }

    It 'converts avd-ops federalavd-handoff/v1 payloads without leaking outputs and enforces lab guards' {
        $pubPoc = @{
            schema                 = 'federalavd-handoff/v1'
            exportMode             = 'public-redacted'
            federalAvdRef          = '83fd7b29e25311a0761f48c06b45209946de55cf'
            path                   = 'poc'
            cloud                  = 'commercial'
            identitySolution       = 'EntraKerberos-CloudOnly'
            isLab                  = $true
            deployedAtUtc          = '2026-12-26T00:00:00Z'
            externalAttachEligible = $true
            automatedHostPool      = $false
            outputs                = @{
                hostPoolResourceId                         = '/subscriptions/<sub-id>/resourceGroups/rg-lab/providers/Microsoft.DesktopVirtualization/hostPools/hp-lab'
                fslogixLocalProfileStorageAccountResourceIds = @()
                subscriptionIds                            = @('<sub-1>')
                labRunId                                   = 'sentinel-lab-run-id'
            }
        }
        $pocRes = ConvertFrom-FederalAvdHandoff -Handoff $pubPoc -VmSku 'Standard_D2as_v6' -OsDiskType 'Premium_LRS'
        $pocRes.JoinType | Should -Be 'entra-joined'
        $pocRes.ProfileStorageSku | Should -Be 'none'
        $pocRes.ProfileAuth | Should -Be 'none'
        $pocRes.VmSku | Should -Be 'Standard_D2as_v6'
        $pocRes.OsDiskType | Should -Be 'Premium_LRS'
        $pocRes.TargetAdapter.mode | Should -Be 'ExternalAttach'
        $pocRes.TopologyMode | Should -Be 'single-subscription'
        ($pocRes | ConvertTo-Json -Depth 8) | Should -Not -Match 'sentinel-lab-run-id'

        $localMulti = @{
            schema                 = 'federalavd-handoff/v1'
            exportMode             = 'local-attach'
            federalAvdRef          = '83fd7b29e25311a0761f48c06b45209946de55cf'
            path                   = 'standard'
            cloud                  = 'commercial'
            identitySolution       = 'EntraKerberos-CloudOnly'
            isLab                  = $true
            deployedAtUtc          = '2026-12-26T00:00:00Z'
            externalAttachEligible = $true
            automatedHostPool      = $false
            outputs                = @{
                hostPoolResourceId                         = '/subscriptions/<sub-id>/resourceGroups/rg-lab/providers/Microsoft.DesktopVirtualization/hostPools/hp-lab'
                fslogixLocalProfileStorageAccountResourceIds = @('/subscriptions/<sub-id>/resourceGroups/rg-lab/providers/Microsoft.Storage/storageAccounts/stlab01')
                subscriptionIds                            = @('<sub-1>', '<sub-2>')
                labRunId                                   = 'sentinel-multi-id'
            }
        }
        $multiRes = ConvertFrom-FederalAvdHandoff -Handoff $localMulti -VmSku 'Standard_D2as_v6' -OsDiskType 'Premium_LRS'
        $multiRes.ProfileStorageSku | Should -Be 'Premium_ZRS'
        $multiRes.ProfileAuth | Should -Be 'entra-kerberos'
        $multiRes.TopologyMode | Should -Be 'multi-subscription'
        $multiRes.TargetAdapter.multiSubscription.monitoringSeparate | Should -BeTrue
        $bundle = New-AvdV2OfflineRunBundle -ScenarioId 'storage-micro-io' -Cloud 'commercial' -VmSku 'Standard_D2as_v6' -Vcpu 2 -MemoryGiB 8 -FederalAvdHandoff $localMulti
        (Protect-AvdV2RunRedaction -RunObject $bundle).Passed | Should -BeTrue

        $autoOps = $pubPoc.Clone()
        $autoOps.path = 'automated'
        $autoOps.automatedHostPool = $true
        $autoRes = ConvertFrom-FederalAvdHandoff -Handoff $autoOps
        $autoRes.HostPoolManagement | Should -Be 'automated'
        $autoRes.AutomatedPoolPolicySafe | Should -BeTrue
        $autoRes.AllowDirectRunCommand | Should -BeFalse

        $govAuto = $autoOps.Clone()
        $govAuto.cloud = 'usgov'
        { ConvertFrom-FederalAvdHandoff -Handoff $govAuto } | Should -Throw '*Commercial*'

        $notLab = $pubPoc.Clone()
        $notLab.isLab = $false
        { ConvertFrom-FederalAvdHandoff -Handoff $notLab } | Should -Throw '*isLab=false*'

        $notEligible = $pubPoc.Clone()
        $notEligible.externalAttachEligible = $false
        { ConvertFrom-FederalAvdHandoff -Handoff $notEligible } | Should -Throw '*externalAttachEligible=false*'

        $badMode = $pubPoc.Clone()
        $badMode.exportMode = 'raw'
        { ConvertFrom-FederalAvdHandoff -Handoff $badMode } | Should -Throw '*exportMode*'

        $badRef = $pubPoc.Clone()
        $badRef.federalAvdRef = 'main'
        { ConvertFrom-FederalAvdHandoff -Handoff $badRef } | Should -Throw '*federalAvdRef*'
    }

    It 'honors -ProfileStorageSku fallback on federalavd-handoff/v1 only when AzureFiles storage is present without extensions' {
        $opsWithStorage = @{
            schema                 = 'federalavd-handoff/v1'
            exportMode             = 'public-redacted'
            federalAvdRef          = '83fd7b29e25311a0761f48c06b45209946de55cf'
            path                   = 'poc'
            cloud                  = 'commercial'
            identitySolution       = 'EntraKerberos-CloudOnly'
            isLab                  = $true
            externalAttachEligible = $true
            outputs                = @{
                fslogixLocalProfileStorageAccountResourceIds = @('/subscriptions/<guid-1>/resourceGroups/<name-1>/providers/Microsoft.Storage/storageAccounts/<name-2>')
            }
        }
        (ConvertFrom-FederalAvdHandoff -Handoff $opsWithStorage -VmSku 'Standard_D2as_v6' -OsDiskType 'Premium_LRS' -ProfileStorageSku 'PremiumV2_LRS').ProfileStorageSku | Should -Be 'PremiumV2_LRS'
        (ConvertFrom-FederalAvdHandoff -Handoff $opsWithStorage -VmSku 'Standard_D2as_v6' -OsDiskType 'Premium_LRS').ProfileStorageSku | Should -Be 'Premium_ZRS'

        $opsNoStorage = $opsWithStorage.Clone()
        $opsNoStorage.outputs = @{ fslogixLocalProfileStorageAccountResourceIds = @() }
        (ConvertFrom-FederalAvdHandoff -Handoff $opsNoStorage -VmSku 'Standard_D2as_v6' -OsDiskType 'Premium_LRS' -ProfileStorageSku 'PremiumV2_LRS').ProfileStorageSku | Should -Be 'none'
    }

    It 'honors explicit -ProfileAuth override on federalavd-handoff/v1 only when storage is present and preserves default mapping when omitted' {
        $opsWithStorage = @{
            schema                 = 'federalavd-handoff/v1'
            exportMode             = 'public-redacted'
            federalAvdRef          = '83fd7b29e25311a0761f48c06b45209946de55cf'
            path                   = 'poc'
            cloud                  = 'commercial'
            identitySolution       = 'EntraKerberos-CloudOnly'
            isLab                  = $true
            externalAttachEligible = $true
            outputs                = @{
                fslogixLocalProfileStorageAccountResourceIds = @('/subscriptions/<guid-1>/resourceGroups/<name-1>/providers/Microsoft.Storage/storageAccounts/<name-2>')
            }
        }
        $overrideRes = ConvertFrom-FederalAvdHandoff -Handoff $opsWithStorage -VmSku 'Standard_D2as_v6' -OsDiskType 'Premium_LRS' -ProfileStorageSku 'PremiumV2_LRS' -ProfileAuth 'storage-key'
        $overrideRes.ProfileAuth | Should -Be 'storage-key'
        $overrideRes.ProfileAuthDetail | Should -Be 'storage-key'

        $defaultRes = ConvertFrom-FederalAvdHandoff -Handoff $opsWithStorage -VmSku 'Standard_D2as_v6' -OsDiskType 'Premium_LRS' -ProfileStorageSku 'PremiumV2_LRS'
        $defaultRes.ProfileAuth | Should -Be 'entra-kerberos'
        $defaultRes.ProfileAuthDetail | Should -Be 'entra-kerberos-cloud-only'

        $opsNoStorage = $opsWithStorage.Clone()
        $opsNoStorage.outputs = @{ fslogixLocalProfileStorageAccountResourceIds = @() }
        $noStorageRes = ConvertFrom-FederalAvdHandoff -Handoff $opsNoStorage -VmSku 'Standard_D2as_v6' -OsDiskType 'Premium_LRS' -ProfileStorageSku 'PremiumV2_LRS' -ProfileAuth 'storage-key'
        $noStorageRes.ProfileAuth | Should -Be 'none'
        $noStorageRes.ProfileAuthDetail | Should -Be 'none'

        { ConvertFrom-FederalAvdHandoff -Handoff $opsWithStorage -ProfileAuth 'bogus' } | Should -Throw '*ProfileAuth*'

        $handoffPath = Join-Path $TestDrive 'ops-handoff-auth.json'
        $opsWithStorage | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $handoffPath -Encoding utf8
        $bmScript = Join-Path $script:RepoRoot 'Invoke-AvdBenchmark.ps1'
        $outDefault = Join-Path $TestDrive 'out-default'
        $outOverride = Join-Path $TestDrive 'out-override'

        & pwsh -NoProfile -File $bmScript -ProfileId 'storage-fslogix-io' -VmSku 'Standard_D2as_v6' -OsDiskType 'Premium_LRS' -ProfileStorageSku 'PremiumV2_LRS' -FederalAvdHandoffPath $handoffPath -Mode 'OfflineFixture' -OutputPath $outDefault | Out-Null
        $LASTEXITCODE | Should -Be 0
        $defaultDoc = Get-Content -LiteralPath (Get-ChildItem -LiteralPath $outDefault -Filter '*.json' | Select-Object -First 1).FullName -Raw | ConvertFrom-Json
        $defaultDoc.environment.profileAuth | Should -Be 'entra-kerberos'

        & pwsh -NoProfile -File $bmScript -ProfileId 'storage-fslogix-io' -VmSku 'Standard_D2as_v6' -OsDiskType 'Premium_LRS' -ProfileStorageSku 'PremiumV2_LRS' -ProfileAuth 'storage-key' -FederalAvdHandoffPath $handoffPath -Mode 'OfflineFixture' -OutputPath $outOverride | Out-Null
        $LASTEXITCODE | Should -Be 0
        $overrideDoc = Get-Content -LiteralPath (Get-ChildItem -LiteralPath $outOverride -Filter '*.json' | Select-Object -First 1).FullName -Raw | ConvertFrom-Json
        $overrideDoc.environment.profileAuth | Should -Be 'storage-key'
    }

    It 'builds a redacted euc-benchmark-run/v2 offline run bundle and catches sovereign endpoints in redaction scan' {
        $bundle = New-AvdV2OfflineRunBundle -ScenarioId 'gpu-remoting-ux' -Cloud 'ussec' -VmSku 'Standard_NV8ads_A10_v5' -Vcpu 8 -MemoryGiB 88
        $bundle.schema | Should -Be 'euc-benchmark-run/v2'
        $bundle.cloud | Should -Be 'ussec'
        $bundle.airGapped | Should -BeTrue
        $bundle.source | Should -Be 'fixture'
        $bundle.redaction.inBatchScannerRan | Should -BeTrue
        $bundle.redaction.redactedArtifactSha256 | Should -Match '^[0-9a-f]{64}$'
        $bundle.redaction.Contains('rawArtifactSha256') | Should -BeFalse
        $bundle.clientDescriptor.product | Should -Not -BeNullOrEmpty
        $bundle.clientDescriptor.decodePath | Should -Be 'hardware'
        $bundle.capabilities.clockCalibration | Should -BeTrue
        $bundle.capabilities.guestPerfMon | Should -BeTrue
        $bundle.covariates.region | Should -Be 'ussecwest'
        $bundle.covariates.driverNetworkPlacement | Should -Be 'in-vnet-single-az'
        (Protect-AvdV2RunRedaction -RunObject $bundle).Passed | Should -BeTrue

        $arm2 = New-AvdV2OfflineRunBundle -ScenarioId 'gpu-remoting-ux' -Cloud 'ussec' -VmSku 'Standard_NV8ads_A10_v5' -Vcpu 8 -MemoryGiB 88
        (Test-AvdV2CapabilityComparability -BaselineBundle $bundle -TreatmentBundle $arm2 -Metric 'lWireMs').Comparable | Should -BeTrue
        $arm2.capabilities.clockCalibration = $false
        $cmp = Test-AvdV2CapabilityComparability -BaselineBundle $bundle -TreatmentBundle $arm2 -Metric 'lWireMs'
        $cmp.Comparable | Should -BeFalse
        { Test-AvdV2CapabilityComparability -BaselineBundle $bundle -TreatmentBundle $arm2 -Metric 'lWireMs' -ThrowOnFailure } | Should -Throw

        foreach ($suffix in @(
            'acct.file.core.usgovcloudapi.net',
            'acct.blob.core.microsoft.scloud',
            'acct.file.core.eaglex.ic.gov',
            'myvault.vault.usgovcloudapi.net'
        )) {
            $scan = Protect-AvdV2RunRedaction -RunObject ([pscustomobject]@{ note = $suffix })
            $scan.Passed | Should -BeFalse -Because "Expected sovereign endpoint '$suffix' to be flagged"
            $scan.Violations | Should -Contain 'sovereign-endpoint'
        }
    }

    It 'builds an offline FederalAVD bundle passing Test-AvdV2ManifestProvenance' {
        $bundleDir = Join-Path $TestDrive 'fedavd-bundle'
        $scriptPath = Join-Path $script:RepoRoot 'packaging' 'federalavd' 'New-AvdBenchmarkOfflineBundle.ps1'
        $out = & $scriptPath -OutputPath $bundleDir
        $out.FileCount | Should -BeGreaterOrEqual 4
        $check = Test-AvdV2ManifestProvenance -RootPath $bundleDir -ManifestPath $out.ManifestPath
        $check.IsValid | Should -BeTrue -Because ($check.Errors -join '; ')
    }

    It 'hardens infra/driver-vm/main.bicep for Zero Trust, CMK, AZ pinning, and air-gapped gallery images' {
        $bicep = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'infra' 'driver-vm' 'main.bicep') -Raw
        foreach ($token in @('securityType', 'TrustedLaunch', 'ConfidentialVM', 'encryptionAtHost', 'acceleratedNetworking', 'diskEncryptionSetResourceId', 'availabilityZone', 'galleryImageVersionResourceId', 'secureBootEnabled', 'vTpmEnabled')) {
            $bicep | Should -Match $token
        }
        $bicep | Should -Not -Match 'core\.windows\.net|vault\.azure\.net|management\.azure\.com'
    }

    It 'keeps all .ps1 and .psm1 files strictly ASCII (U+0000-U+007F)' {
        $scripts = Get-ChildItem -Path $script:RepoRoot -Recurse -File -Include '*.ps1', '*.psm1' |
            Where-Object { $_.FullName -notmatch '\\\.worktrees\\' }
        foreach ($s in $scripts) {
            $content = Get-Content -LiteralPath $s.FullName -Raw
            ($content -match '[^\x00-\x7F]') | Should -BeFalse -Because "Non-ASCII character detected in $($s.FullName)"
        }
    }
}

Describe 'Wave 2A Hybrid & Azure Local Contracts, Quarantine, BYO Target Adapter & Redaction' {
    BeforeAll {
        Import-Module (Join-Path $script:RepoRoot 'scripts' 'runner' 'AvdBenchmarkRunner.psm1') -Force
        $script:RunV2Schema = Read-RunnerJsonSafe -Path (Join-Path $script:RepoRoot 'contracts' 'benchmark-run-v2.schema.json')
        $script:AdapterSchema = Read-RunnerJsonSafe -Path (Join-Path $script:RepoRoot 'contracts' 'target-adapter.schema.json')
    }

    It 'Enforces C25 /v2 byte-freeze SHA-256 on contracts/benchmark-result.schema.json' {
        $c25Path = Join-Path $script:RepoRoot 'contracts' 'benchmark-result.schema.json'
        $actualHash = (Get-FileHash -LiteralPath $c25Path -Algorithm SHA256).Hash.ToLowerInvariant()
        $actualHash | Should -Be '1f8e18c407cf1cc21368664ff4929ebddea2b4fa1f5d97d78c402e999cc6ed35'
    }

    It 'Validates target-adapter.schema.json for byo-external-attach, deprecated external-byo, L3/mixed rejection, and Decision 5 arc-run-command gate' {
        $byoAdapter = (ConvertFrom-ByoAvdTarget -HostPlacement 'avd-hybrid' -ExecutionTransport 'log-analytics-only').TargetAdapter
        $byoAdapter['targetSource'] | Should -Be 'byo-external-attach'
        $byoJson = $byoAdapter | ConvertTo-Json -Depth 6
        { Test-RunnerJsonSchema -Data (Read-RunnerJsonSafe -RawText $byoJson) -Schema $script:AdapterSchema -RootSchema $script:AdapterSchema -ThrowOnError } | Should -Not -Throw

        $legacyAdapter = Read-RunnerJsonSafe -RawText $byoJson
        $legacyAdapter['targetSource'] = 'external-byo'
        { Test-RunnerJsonSchema -Data $legacyAdapter -Schema $script:AdapterSchema -RootSchema $script:AdapterSchema -ThrowOnError } | Should -Not -Throw

        foreach ($badPlacement in @('mixed', 'L3')) {
            $bad = Read-RunnerJsonSafe -RawText $byoJson
            $bad['hostPlacement'] = $badPlacement
            { Test-RunnerJsonSchema -Data $bad -Schema $script:AdapterSchema -RootSchema $script:AdapterSchema -ThrowOnError } | Should -Throw
        }

        $arcGood = (ConvertFrom-ByoAvdTarget `
            -HostPlacement 'azure-local' `
            -ExecutionTransport 'arc-run-command' `
            -ProductionPool $false `
            -AllowInvasiveProbes $false `
            -GoBatchApproved $true `
            -WrittenCostEstimateUsd 12.5 `
            -ApprovalBatchHash ('b' * 64) `
            -TeardownDeadlineUtc '2026-12-29T00:00:00Z').TargetAdapter
        $arcGoodJson = $arcGood | ConvertTo-Json -Depth 6
        { Test-RunnerJsonSchema -Data (Read-RunnerJsonSafe -RawText $arcGoodJson) -Schema $script:AdapterSchema -RootSchema $script:AdapterSchema -ThrowOnError } | Should -Not -Throw

        $arcProdPool = Read-RunnerJsonSafe -RawText $arcGoodJson
        $arcProdPool['productionPool'] = $true
        { Test-RunnerJsonSchema -Data $arcProdPool -Schema $script:AdapterSchema -RootSchema $script:AdapterSchema -ThrowOnError } | Should -Throw

        $arcMissingHash = Read-RunnerJsonSafe -RawText $arcGoodJson
        $arcMissingHash.Remove('approvalBatchHash')
        { Test-RunnerJsonSchema -Data $arcMissingHash -Schema $script:AdapterSchema -RootSchema $script:AdapterSchema -ThrowOnError } | Should -Throw

        $arcInputJson = @{
            hostPlacement          = 'azure-local'
            executionTransport     = 'arc-run-command'
            productionPool         = $false
            allowInvasiveProbes    = $false
            goBatchApproved        = $true
            writtenCostEstimateUsd = 14.25
            approvalBatchHash      = ('e' * 64)
            teardownDeadlineUtc    = '2026-12-29T00:00:00Z'
        } | ConvertTo-Json -Depth 4
        $arcFromInput = (ConvertFrom-ByoAvdTarget -InputObject $arcInputJson).TargetAdapter
        $arcFromInput['productionPool'] | Should -BeFalse
        $arcFromInput['allowInvasiveProbes'] | Should -BeFalse
        $arcFromInput['goBatchApproved'] | Should -BeTrue
        $arcFromInput['writtenCostEstimateUsd'] | Should -Be 14.25
        $arcFromInput['approvalBatchHash'] | Should -Be ('e' * 64)
        $arcFromInput['teardownDeadlineUtc'] | Should -Be '2026-12-29T00:00:00Z'
        $arcFromInputJson = $arcFromInput | ConvertTo-Json -Depth 6
        $adapterSchemaPath = Join-Path $script:RepoRoot 'contracts' 'target-adapter.schema.json'
        ($arcFromInputJson | Test-Json -SchemaFile $adapterSchemaPath) | Should -BeTrue
        { Test-RunnerJsonSchema -Data (Read-RunnerJsonSafe -RawText $arcFromInputJson) -Schema $script:AdapterSchema -RootSchema $script:AdapterSchema -ThrowOnError } | Should -Not -Throw
    }

    It 'Enforces placement-bound <=48-char vmSku, trailing-newline safety, hypervisor/storage enums, and Decision 6 source quarantine in benchmark-run-v2.schema.json' {
        $azBase = New-AvdV2OfflineRunBundle -ScenarioId 'knowledge-worker-multiapp' -Cloud 'commercial' -VmSku 'Standard_D8ads_v5'
        $azJson = $azBase | ConvertTo-Json -Depth 12
        $azParsed = Read-RunnerJsonSafe -RawText $azJson
        { Test-RunnerJsonSchema -Data $azParsed -Schema $script:RunV2Schema -RootSchema $script:RunV2Schema -ThrowOnError } | Should -Not -Throw

        # Positive Azure Local estate observational-only run
        $azLocal = Read-RunnerJsonSafe -RawText $azJson
        $azLocal['mode'] = 'ExternalAttach'
        $azLocal['source'] = 'estate'
        $azLocal['platform'] = 'local'
        $azLocal['hostPlacement'] = 'azure-local'
        $azLocal['hypervisor'] = 'azure-local-hci'
        $azLocal['costNormalizationStatus'] = 'unavailable-byo'
        $azLocal['inferenceClass'] = 'observational-only'
        $azLocal['executionTransport'] = 'log-analytics-only'
        $azLocal['hardwareDescriptor']['vmSku'] = 'AzureLocal_8vCPU_32GiB'
        $azLocal['hardwareDescriptor']['osDiskType'] = 'LocalStorageSpacesDirect'
        $azLocal['middleware']['profileStorageSku'] = 'LocalSMB'
        { Test-RunnerJsonSchema -Data $azLocal -Schema $script:RunV2Schema -RootSchema $script:RunV2Schema -ThrowOnError } | Should -Not -Throw

        # Positive AVD Hybrid manual-ingest run with manualIngest metadata
        $hybrid = Read-RunnerJsonSafe -RawText $azJson
        $hybrid['mode'] = 'ExternalAttach'
        $hybrid['source'] = 'estate'
        $hybrid['hostPlacement'] = 'avd-hybrid'
        $hybrid['hypervisor'] = 'hyper-v'
        $hybrid['costNormalizationStatus'] = 'unavailable-byo'
        $hybrid['inferenceClass'] = 'observational-only'
        $hybrid['executionTransport'] = 'manual-ingest'
        $hybrid['manualIngest'] = @{
            maxClockSkewMs = 250
            operatorSigned = $true
            evidenceSha256 = ('c' * 64)
            harnessVersion = '2.1.0'
        }
        $hybrid['hardwareDescriptor']['vmSku'] = 'Hybrid_16vCPU_64GiB'
        $hybrid['hardwareDescriptor']['osDiskType'] = 'LocalNVMe'
        $hybrid['middleware']['profileStorageSku'] = 'ExternalSMB'
        { Test-RunnerJsonSchema -Data $hybrid -Schema $script:RunV2Schema -RootSchema $script:RunV2Schema -ThrowOnError } | Should -Not -Throw

        $hybridCustom = Read-RunnerJsonSafe -RawText ($hybrid | ConvertTo-Json -Depth 12)
        $hybridCustom['hardwareDescriptor']['vmSku'] = 'Custom_8vCPU_32GiB'
        { Test-RunnerJsonSchema -Data $hybridCustom -Schema $script:RunV2Schema -RootSchema $script:RunV2Schema -ThrowOnError } | Should -Not -Throw

        # Negative: mixed and L3 rejected
        foreach ($badHp in @('mixed', 'L3')) {
            $bad = Read-RunnerJsonSafe -RawText $azJson
            $bad['hostPlacement'] = $badHp
            { Test-RunnerJsonSchema -Data $bad -Schema $script:RunV2Schema -RootSchema $script:RunV2Schema -ThrowOnError } | Should -Throw
        }

        # Negative: 0vCPU, 0GiB, 49-char vmSku, trailing-newline vmSku, cross-placement SKU mismatch
        $badZeroCpu = Read-RunnerJsonSafe -RawText ($azLocal | ConvertTo-Json -Depth 12)
        $badZeroCpu['hardwareDescriptor']['vmSku'] = 'AzureLocal_0vCPU_32GiB'
        { Test-RunnerJsonSchema -Data $badZeroCpu -Schema $script:RunV2Schema -RootSchema $script:RunV2Schema -ThrowOnError } | Should -Throw

        $badZeroMem = Read-RunnerJsonSafe -RawText ($azLocal | ConvertTo-Json -Depth 12)
        $badZeroMem['hardwareDescriptor']['vmSku'] = 'AzureLocal_8vCPU_0GiB'
        { Test-RunnerJsonSchema -Data $badZeroMem -Schema $script:RunV2Schema -RootSchema $script:RunV2Schema -ThrowOnError } | Should -Throw

        $badLen49 = Read-RunnerJsonSafe -RawText $azJson
        $badLen49['hardwareDescriptor']['vmSku'] = 'Standard_' + ('A' * 40)
        { Test-RunnerJsonSchema -Data $badLen49 -Schema $script:RunV2Schema -RootSchema $script:RunV2Schema -ThrowOnError } | Should -Throw

        $badTrailingNl = Read-RunnerJsonSafe -RawText $azJson
        $badTrailingNl['hardwareDescriptor']['vmSku'] = "Standard_D8s_v5`n"
        { Test-RunnerJsonSchema -Data $badTrailingNl -Schema $script:RunV2Schema -RootSchema $script:RunV2Schema -ThrowOnError } | Should -Throw

        $badCrossSku = Read-RunnerJsonSafe -RawText ($azLocal | ConvertTo-Json -Depth 12)
        $badCrossSku['hardwareDescriptor']['vmSku'] = 'Standard_D8s_v5'
        { Test-RunnerJsonSchema -Data $badCrossSku -Schema $script:RunV2Schema -RootSchema $script:RunV2Schema -ThrowOnError } | Should -Throw

        # Negative: estate without observational-only, fixture when mode != OfflineFixture
        $badEstateConf = Read-RunnerJsonSafe -RawText ($azLocal | ConvertTo-Json -Depth 12)
        $badEstateConf['inferenceClass'] = 'confirmatory'
        { Test-RunnerJsonSchema -Data $badEstateConf -Schema $script:RunV2Schema -RootSchema $script:RunV2Schema -ThrowOnError } | Should -Throw

        $badFixtureMode = Read-RunnerJsonSafe -RawText $azJson
        $badFixtureMode['mode'] = 'SandboxBatch'
        $badFixtureMode['source'] = 'fixture'
        { Test-RunnerJsonSchema -Data $badFixtureMode -Schema $script:RunV2Schema -RootSchema $script:RunV2Schema -ThrowOnError } | Should -Throw

        # Corpus quarantine in Export-AvdV2Corpus
        $azureSandbox = Read-RunnerJsonSafe -RawText $azJson
        $azureSandbox['mode'] = 'SandboxBatch'
        $azureSandbox['source'] = 'sandbox'
        $azureSandbox['hostPlacement'] = 'azure'
        $azureSandbox['inferenceClass'] = 'confirmatory'
        $admitted = @(Export-AvdV2Corpus -Records @($azureSandbox, $azLocal, $hybrid, $azParsed))
        $admitted.Count | Should -Be 1
        $admitted[0]['source'] | Should -Be 'sandbox'

        { Export-AvdV2Corpus -Records @($azLocal) -ThrowOnQuarantined } | Should -Throw '*quarantined*'
    }

    It 'Supports ConvertFrom-ByoAvdTarget from handoff JSON or C11 pool slice, blocks placement spoofing, and fails closed on live arc-run-command' {
        $handoffJson = @{
            schema             = 'byo-deployer-handoff/v1'
            hostPlacement      = 'avd-hybrid'
            cloud              = 'usgov'
            connectivity       = 'connected'
            profileStorageType = 'local-smb'
        } | ConvertTo-Json -Depth 4
        $res = ConvertFrom-ByoAvdTarget -InputObject $handoffJson -Vcpu 8 -MemoryGiB 32
        $res.TargetAdapter.targetSource | Should -Be 'byo-external-attach'
        $res.HostPlacement | Should -Be 'avd-hybrid'
        $res.CostNormalizationStatus | Should -Be 'unavailable-byo'
        $res.InferenceClass | Should -Be 'observational-only'
        $res.VmSku | Should -Be 'Hybrid_8vCPU_32GiB'
        $res.ProfileStorageSku | Should -Be 'LocalSMB'
        $res.PostIngestionRedaction | Should -BeTrue

        $c11Local = @{
            hostPlacement = 'azure-local'
            sessionHosts  = @{ total = 4; azureLocalHosts = 4; arcConnected = 4 }
        }
        $localRes = ConvertFrom-ByoAvdTarget -InputObject $c11Local -Vcpu 16 -MemoryGiB 64
        $localRes.VmSku | Should -Be 'AzureLocal_16vCPU_64GiB'
        $localRes.OsDiskType | Should -Be 'LocalStorageSpacesDirect'

        # Placement spoofing & L3 / mixed rejections
        { ConvertFrom-ByoAvdTarget -InputObject @{ hostPlacement = 'azure'; sessionHosts = @{ arcConnected = 2; azureLocalHosts = 0 } } } | Should -Throw '*spoofing*'
        { ConvertFrom-ByoAvdTarget -InputObject @{ hostPlacement = 'azure-local'; sessionHosts = @{ arcConnected = 2; azureLocalHosts = 0 } } } | Should -Throw '*azureLocalHosts*'
        { ConvertFrom-ByoAvdTarget -HostPlacement 'mixed' } | Should -Throw '*mixed*'
        { ConvertFrom-ByoAvdTarget -HostPlacement 'azure-local' -Connectivity 'disconnected' } | Should -Throw '*L3*'
        { ConvertFrom-ByoAvdTarget -HostPlacement 'azure-local' -Connectivity 'L3' } | Should -Throw '*L3*'

        # Live arc-run-command fail-closed guard until Wave 2C
        {
            ConvertFrom-ByoAvdTarget `
                -HostPlacement 'azure-local' `
                -ExecutionTransport 'arc-run-command' `
                -ProductionPool $false `
                -AllowInvasiveProbes $false `
                -GoBatchApproved $true `
                -WrittenCostEstimateUsd 5.0 `
                -ApprovalBatchHash ('d' * 64) `
                -TeardownDeadlineUtc '2026-12-29T00:00:00Z' `
                -ExecuteLive
        } | Should -Throw '*not implemented until Wave 2C*'
    }

    It 'Expands Protect-AvdV2RunRedaction and Protect-RunnerRedactedText for IPv4 private/public, IPv6, Unicode Tags/bidi, Azure endpoints, provider tokens, and KnownHostnames' {
        $privIp = @('10', '24', '16', '8') -join '.'
        $pubIp = @('198', '51', '100', '44') -join '.'
        $ip6 = @('2001', 'db8', '0', '0', '0', '0', '0', '9') -join ':'
        $bidi = [string][char]0x202E
        $tagChar = [char]::ConvertFromUtf32(0xE0020)
        $pem = ('-----BEGIN PRIVATE ' + 'KEY-----') + "`nAAAA`n" + ('-----END PRIVATE ' + 'KEY-----')
        $sas = 'https://st01.blob.core.windows.net/c?sv=2023-01-03&sig=AbCdEf123456%3D'
        $ghTok = 'ghp_' + ('A1b2C3d4E5' * 3)
        $awsTok = 'AKIA' + 'IOSFODNN7EXAMPLE'

        $dirty = [pscustomobject]@{
            privIp  = $privIp
            pubIp   = $pubIp
            ip6     = $ip6
            stealth = "host$bidi$tagChar"
            opins   = 'ws01.ods.opinsights.azure.com'
            monitor = 'dce01.eastus2-1.ingest.monitor.azure.com'
            blob    = $sas
            pem     = $pem
            gh      = $ghTok
            aws     = $awsTok
            known   = 'azl-node-09.corp.local'
        }

        $scan = Protect-AvdV2RunRedaction -RunObject $dirty -KnownHostnames @('azl-node-09.corp.local')
        $scan.Passed | Should -BeFalse
        $scan.Violations | Should -Contain 'ipv4'
        $scan.Violations | Should -Contain 'ipv4-private'
        $scan.Violations | Should -Contain 'ipv4-public'
        $scan.Violations | Should -Contain 'ipv6'
        $scan.Violations | Should -Contain 'unicode-bidi-or-tag'
        $scan.Violations | Should -Contain 'azure-endpoint'
        $scan.Violations | Should -Contain 'pem-private-key'
        $scan.Violations | Should -Contain 'sas-token'
        $scan.Violations | Should -Contain 'provider-token'
        $scan.Violations | Should -Contain 'known-hostname'

        $rawText = "priv=$privIp pub=$pubIp ip6=$ip6 stealth=ok$bidi$tagChar op=ws01.ods.opinsights.azure.com mon=dce01.ingest.monitor.azure.com gh=$ghTok aws=$awsTok host=azl-node-09.corp.local"
        $redacted = Protect-RunnerRedactedText -Text $rawText -ExtraKnownValues @('azl-node-09.corp.local')
        $redacted | Should -Not -Match ([regex]::Escape($privIp))
        $redacted | Should -Not -Match ([regex]::Escape($pubIp))
        $redacted | Should -Not -Match 'opinsights\.azure\.com'
        $redacted | Should -Not -Match 'monitor\.azure\.com'
        $redacted | Should -Not -Match ([regex]::Escape($ghTok))
        $redacted | Should -Not -Match ([regex]::Escape($awsTok))
        $redacted | Should -Not -Match 'azl-node-09'
        $bytes = [System.Text.UTF8Encoding]::new($false).GetBytes($redacted)
        { Test-RunnerRedactedBytes -Bytes $bytes -KnownValues @('azl-node-09.corp.local') -ContextLabel 'wave2a-redaction' } | Should -Not -Throw
    }
}

Describe 'Phase 5 Exploratory Waiver: Windows 365 ExternalAttach & Degraded Non-SYSTEM Boundary' {
    BeforeAll {
        Import-Module (Join-Path $script:RepoRoot 'scripts' 'AvdBenchmark.psm1') -Force
        Import-Module (Join-Path $script:RepoRoot 'scripts' 'runner' 'AvdBenchmarkRunner.psm1') -Force
        $script:Win365RunV2Schema = Read-RunnerJsonSafe -Path (Join-Path $script:RepoRoot 'contracts' 'benchmark-run-v2.schema.json')
        $script:Win365AdapterSchema = Read-RunnerJsonSafe -Path (Join-Path $script:RepoRoot 'contracts' 'target-adapter.schema.json')
    }

    It 'Documents the dated 2026-12-28 Phase 5 exploratory waiver in README.md' {
        $readme = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'README.md') -Raw
        $readme | Should -Match 'Phase 5 Exploratory Waiver: Windows 365 ExternalAttach \(2026-12-28\)'
        $readme | Should -Match 'observational-only'
        $readme | Should -Match 'unavailable-byo'
        $readme | Should -Match 'ExternalAttach'
        $readme | Should -Match 'degradedNonSystemSupported'
    }

    It 'Validates target-adapter.schema.json and ConvertFrom-ByoAvdTarget for windows365 ExternalAttach and fails closed on invalid modes/transports/privileges' {
        $rdpRes = ConvertFrom-ByoAvdTarget -Platform 'windows365' -Vcpu 4 -MemoryGiB 16
        $rdpRes.TargetAdapter.platform | Should -Be 'windows365'
        $rdpRes.TargetAdapter.mode | Should -Be 'ExternalAttach'
        $rdpRes.TargetAdapter.targetSource | Should -Be 'byo-external-attach'
        $rdpRes.TargetAdapter.executionTransport | Should -Be 'rdp-session-harness'
        $rdpRes.TargetAdapter.degradedNonSystemSupported | Should -BeTrue
        $rdpRes.TargetAdapter.operations.stageAndVerifyGuest | Should -BeFalse
        $rdpRes.InferenceClass | Should -Be 'observational-only'
        $rdpRes.CostNormalizationStatus | Should -Be 'unavailable-byo'
        $rdpRes.VmSku | Should -Be 'Win365_4vCPU_16GiB'
        $rdpRes.Phase5Waiver.Date | Should -Be '2026-12-28'
        $rdpRes.Phase5Waiver.Scope | Should -Be 'exploratory-single-seat-non-inferential'

        $rdpJson = $rdpRes.TargetAdapter | ConvertTo-Json -Depth 6
        { Test-RunnerJsonSchema -Data (Read-RunnerJsonSafe -RawText $rdpJson) -Schema $script:Win365AdapterSchema -RootSchema $script:Win365AdapterSchema -ThrowOnError } | Should -Not -Throw

        $manualRes = ConvertFrom-ByoAvdTarget -InputObject @{
            platform           = 'windows365'
            mode               = 'ExternalAttach'
            executionTransport = 'manual-ingest'
            cloud              = 'usgov'
        }
        $manualJson = $manualRes.TargetAdapter | ConvertTo-Json -Depth 6
        { Test-RunnerJsonSchema -Data (Read-RunnerJsonSafe -RawText $manualJson) -Schema $script:Win365AdapterSchema -RootSchema $script:Win365AdapterSchema -ThrowOnError } | Should -Not -Throw

        # Fail-closed converter guards
        { ConvertFrom-ByoAvdTarget -Platform 'windows365' -Mode 'SandboxBatch' } | Should -Throw '*ExternalAttach*'
        { ConvertFrom-ByoAvdTarget -Platform 'windows365' -ExecutionTransport 'azure-run-command' } | Should -Throw '*azure-run-command*'
        { ConvertFrom-ByoAvdTarget -Platform 'windows365' -ExecutionTransport 'arc-run-command' } | Should -Throw '*arc-run-command*'
        { ConvertFrom-ByoAvdTarget -Platform 'windows365' -ExecutionTransport 'log-analytics-only' } | Should -Throw '*log-analytics-only*'
        { ConvertFrom-ByoAvdTarget -InputObject @{ platform = 'windows365'; capabilities = @{ systemPrivilegeStaging = $true } } } | Should -Throw '*systemPrivilegeStaging*'
        { ConvertFrom-ByoAvdTarget -InputObject @{ platform = 'windows365'; capabilities = @{ hostTenancyVisibility = $true } } } | Should -Throw '*hostTenancyVisibility*'
        { ConvertFrom-ByoAvdTarget -InputObject @{ platform = 'windows365'; degradedNonSystemSupported = $false } } | Should -Throw '*degradedNonSystemSupported*'

        # Schema rejections for windows365 target-adapter
        $badMode = Read-RunnerJsonSafe -RawText $rdpJson
        $badMode['mode'] = 'SandboxBatch'
        { Test-RunnerJsonSchema -Data $badMode -Schema $script:Win365AdapterSchema -RootSchema $script:Win365AdapterSchema -ThrowOnError } | Should -Throw

        $badTransport = Read-RunnerJsonSafe -RawText $rdpJson
        $badTransport['executionTransport'] = 'azure-run-command'
        { Test-RunnerJsonSchema -Data $badTransport -Schema $script:Win365AdapterSchema -RootSchema $script:Win365AdapterSchema -ThrowOnError } | Should -Throw

        $badDegraded = Read-RunnerJsonSafe -RawText $rdpJson
        $badDegraded['degradedNonSystemSupported'] = $false
        { Test-RunnerJsonSchema -Data $badDegraded -Schema $script:Win365AdapterSchema -RootSchema $script:Win365AdapterSchema -ThrowOnError } | Should -Throw

        $badStage = Read-RunnerJsonSafe -RawText $rdpJson
        $badStage['operations']['stageAndVerifyGuest'] = $true
        { Test-RunnerJsonSchema -Data $badStage -Schema $script:Win365AdapterSchema -RootSchema $script:Win365AdapterSchema -ThrowOnError } | Should -Throw
    }

    It 'Validates benchmark-run-v2.schema.json for windows365 ExternalAttach with frontline licensingBasis and enforces non-SYSTEM and C25 quarantine gates' {
        $w365Bundle = New-AvdV2OfflineRunBundle -ScenarioId 'knowledge-worker-multiapp' -Platform 'windows365' -Vcpu 4 -MemoryGiB 16
        $w365Bundle.mode | Should -Be 'ExternalAttach'
        $w365Bundle.executionTransport | Should -Be 'rdp-session-harness'
        $w365Bundle.inferenceClass | Should -Be 'observational-only'
        $w365Bundle.costNormalizationStatus | Should -Be 'unavailable-byo'
        $w365Bundle.capabilities.systemPrivilegeStaging | Should -BeFalse
        $w365Bundle.capabilities.hostTenancyVisibility | Should -BeFalse
        $w365Bundle.hardwareDescriptor.vmSku | Should -Be 'Win365_4vCPU_16GiB'

        $w365Json = $w365Bundle | ConvertTo-Json -Depth 12
        { Test-RunnerJsonSchema -Data (Read-RunnerJsonSafe -RawText $w365Json) -Schema $script:Win365RunV2Schema -RootSchema $script:Win365RunV2Schema -ThrowOnError } | Should -Not -Throw

        foreach ($basis in @('frontline-shared', 'frontline-dedicated')) {
            $fl = Read-RunnerJsonSafe -RawText $w365Json
            $fl['covariates']['licensingBasis'] = $basis
            $fl['hardwareDescriptor']['vmSku'] = 'CPC_8vCPU_32GiB'
            $fl['executionTransport'] = 'manual-ingest'
            { Test-RunnerJsonSchema -Data $fl -Schema $script:Win365RunV2Schema -RootSchema $script:Win365RunV2Schema -ThrowOnError } | Should -Not -Throw
        }

        # Negative schema cases for windows365
        $badSandbox = Read-RunnerJsonSafe -RawText $w365Json
        $badSandbox['mode'] = 'SandboxBatch'
        { Test-RunnerJsonSchema -Data $badSandbox -Schema $script:Win365RunV2Schema -RootSchema $script:Win365RunV2Schema -ThrowOnError } | Should -Throw

        $badAzCmd = Read-RunnerJsonSafe -RawText $w365Json
        $badAzCmd['executionTransport'] = 'azure-run-command'
        { Test-RunnerJsonSchema -Data $badAzCmd -Schema $script:Win365RunV2Schema -RootSchema $script:Win365RunV2Schema -ThrowOnError } | Should -Throw

        $badSys = Read-RunnerJsonSafe -RawText $w365Json
        $badSys['capabilities']['systemPrivilegeStaging'] = $true
        { Test-RunnerJsonSchema -Data $badSys -Schema $script:Win365RunV2Schema -RootSchema $script:Win365RunV2Schema -ThrowOnError } | Should -Throw

        $badTenancy = Read-RunnerJsonSafe -RawText $w365Json
        $badTenancy['capabilities']['hostTenancyVisibility'] = $true
        { Test-RunnerJsonSchema -Data $badTenancy -Schema $script:Win365RunV2Schema -RootSchema $script:Win365RunV2Schema -ThrowOnError } | Should -Throw

        $badArm = Read-RunnerJsonSafe -RawText $w365Json
        $badArm['scenario']['arm'] = 'treatment'
        { Test-RunnerJsonSchema -Data $badArm -Schema $script:Win365RunV2Schema -RootSchema $script:Win365RunV2Schema -ThrowOnError } | Should -Throw

        $badConf = Read-RunnerJsonSafe -RawText $w365Json
        $badConf['inferenceClass'] = 'confirmatory'
        { Test-RunnerJsonSchema -Data $badConf -Schema $script:Win365RunV2Schema -RootSchema $script:Win365RunV2Schema -ThrowOnError } | Should -Throw

        $badSku = Read-RunnerJsonSafe -RawText $w365Json
        $badSku['hardwareDescriptor']['vmSku'] = 'Standard_D8ads_v5'
        { Test-RunnerJsonSchema -Data $badSku -Schema $script:Win365RunV2Schema -RootSchema $script:Win365RunV2Schema -ThrowOnError } | Should -Throw

        # Fail-closed C25 & corpus export gates even if inferenceClass/source were spoofed
        $spoofedW365 = Read-RunnerJsonSafe -RawText $w365Json
        $spoofedW365['source'] = 'sandbox'
        $spoofedW365['inferenceClass'] = 'confirmatory'
        $spoofedW365['costNormalizationStatus'] = 'normalized'
        (@(Export-AvdV2Corpus -Records @($spoofedW365))).Count | Should -Be 0
        { Export-AvdV2Corpus -Records @($spoofedW365) -ThrowOnQuarantined } | Should -Throw '*windows365*'

        { New-AvdV2OfflineRunBundle -Platform 'windows365' -Mode 'SandboxBatch' } | Should -Throw '*SandboxBatch*'
        { New-AvdV2OfflineRunBundle -Platform 'windows365' -Capabilities @{ systemPrivilegeStaging = $true } } | Should -Throw '*systemPrivilegeStaging*'
        { Invoke-AvdBenchmarkProfile -ProfileId 'multisession-density' -Platform 'windows365' } | Should -Throw '*windows365*'

        $c25Rec = Invoke-AvdBenchmarkProfile -ProfileId 'multisession-density' -VmSku 'Standard_E4s_v5' -Mode OfflineFixture
        $c25Rec['platform'] = 'windows365'
        $c25Check = Test-AvdBenchmarkResult -InputObject $c25Rec
        $c25Check.IsValid | Should -BeFalse
        ($c25Check.Errors -join ' ') | Should -Match 'windows365'
    }
}
