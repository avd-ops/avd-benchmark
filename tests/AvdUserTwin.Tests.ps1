Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

BeforeAll {
    $repoRoot = Split-Path -Parent $PSScriptRoot
    Import-Module (Join-Path $repoRoot 'scripts' 'twin' 'AvdUserTwin.psm1') -Force
    Import-Module (Join-Path $repoRoot 'scripts' 'AvdBenchmarkV2.psm1') -Force
    Import-Module (Join-Path $repoRoot 'scripts' 'AvdBenchmark.psm1') -Force
    $script:RepoRoot = $repoRoot
}

Describe 'Test-AvdUserTwinConfig' {
    It 'accepts templates/user-twin/application.offline.json' {
        $cfg = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'templates' 'user-twin' 'application.offline.json') -Raw | ConvertFrom-Json
        $res = Test-AvdUserTwinConfig -Config $cfg
        $res.IsValid | Should -BeTrue -Because ($res.Errors -join '; ')
    }

    It 'rejects enabled server hooks, non-negative Listener.Port, traversal paths, and unknown keys' {
        $cfg = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'templates' 'user-twin' 'application.offline.json') -Raw | ConvertFrom-Json
        $cfg.Sockets.IsEnabled = $true
        $cfg.ClientResults.IsEnabled = $true
        $cfg.Listener.Port = 8080
        $cfg.Timeline.Location = '..\outside.json'
        $cfg | Add-Member -NotePropertyName 'UnexpectedKey' -NotePropertyValue $true

        $res = Test-AvdUserTwinConfig -Config $cfg
        $res.IsValid | Should -BeFalse
        ($res.Errors -join ' ') | Should -Match 'Sockets\.IsEnabled'
        ($res.Errors -join ' ') | Should -Match 'ClientResults\.IsEnabled'
        ($res.Errors -join ' ') | Should -Match 'Listener\.Port'
        ($res.Errors -join ' ') | Should -Match 'Timeline\.Location'
        ($res.Errors -join ' ') | Should -Match 'Unknown top-level'
    }
}

Describe 'Test-AvdUserTwinTimeline' {
    It 'validates all five persona timelines under templates/user-twin/timeline.*.json' {
        $files = Get-ChildItem -LiteralPath (Join-Path $script:RepoRoot 'templates' 'user-twin') -Filter 'timeline.*.json' -File
        $files.Count | Should -Be 5
        foreach ($f in $files) {
            $tl = Get-Content -LiteralPath $f.FullName -Raw | ConvertFrom-Json
            $res = Test-AvdUserTwinTimeline -Timeline $tl
            $res.IsValid | Should -BeTrue -Because "$($f.Name): $($res.Errors -join '; ')"
        }
    }

    It 'rejects Outlook/AutoItX handlers, non-100 weights, missing browser preflight, and public URLs' {
        $tl = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'templates' 'user-twin' 'timeline.light.json') -Raw | ConvertFrom-Json
        $tl.handlers[0].requiresBrowserPreflight = $false
        $tl.handlers[0].mockUrls = @('https://public.contoso.org/')
        $tl.handlers[1].handler = 'Outlookv2'
        $tl.handlers[2].weightPct = 10

        $res = Test-AvdUserTwinTimeline -Timeline $tl
        $res.IsValid | Should -BeFalse
        ($res.Errors -join ' ') | Should -Match 'requiresBrowserPreflight'
        ($res.Errors -join ' ') | Should -Match 'internal\.example\.com'
        ($res.Errors -join ' ') | Should -Match 'Disallowed non-OSS handler'
        ($res.Errors -join ' ') | Should -Match 'sum strictly to 100'
    }

    It 'accepts LightWord, LightExcel, and LightPowerPoint handlers in MIT-only timelines' {
        $tl = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'templates' 'user-twin' 'timeline.light.json') -Raw | ConvertFrom-Json
        $tl.handlers = @(
            [pscustomobject]@{ handler = 'LightWord'; weightPct = 40; requiresBrowserPreflight = $false; commands = @('random') },
            [pscustomobject]@{ handler = 'LightExcel'; weightPct = 30; requiresBrowserPreflight = $false; commands = @('random') },
            [pscustomobject]@{ handler = 'LightPowerPoint'; weightPct = 30; requiresBrowserPreflight = $false; commands = @('random') }
        )

        $res = Test-AvdUserTwinTimeline -Timeline $tl
        $res.IsValid | Should -BeTrue -Because ($res.Errors -join '; ')
    }
}

Describe 'Test-AvdUserTwinManifestMitOnly' {
    It 'accepts clean MIT-only manifests and enforces -RequireWebDriver when requested' {
        $digest = 'a' * 64
        $mit = [pscustomobject]@{
            files = @(
                [pscustomobject]@{ path = 'bin/ghosts.exe'; sha256 = $digest },
                [pscustomobject]@{ path = 'config/application.json'; sha256 = $digest }
            )
        }
        (Test-AvdUserTwinManifestMitOnly -Manifest $mit).IsValid | Should -BeTrue
        $needDriver = Test-AvdUserTwinManifestMitOnly -Manifest $mit -RequireWebDriver
        $needDriver.IsValid | Should -BeFalse
        ($needDriver.Errors -join ' ') | Should -Match 'msedgedriver\.exe'

        $withDriver = [pscustomobject]@{
            files = @(
                [pscustomobject]@{ path = 'bin/ghosts.exe'; sha256 = $digest },
                [pscustomobject]@{ path = 'bin/msedgedriver.exe'; sha256 = $digest }
            )
        }
        (Test-AvdUserTwinManifestMitOnly -Manifest $withDriver -RequireWebDriver).IsValid | Should -BeTrue
    }

    It 'rejects Redemption.dll, Redemption64.dll, Interop.Redemption.dll, Interop.AutoItX3Lib.dll, and AutoItX binaries' {
        $digest = 'b' * 64
        foreach ($badFile in @('lib/Redemption.dll', 'lib/Redemption64.dll', 'lib/Interop.Redemption.dll', 'lib/Interop.AutoItX3Lib.dll', 'bin/AutoItX3_x64.dll')) {
            $m = [pscustomobject]@{
                files = @(
                    [pscustomobject]@{ path = $badFile; sha256 = $digest }
                )
            }
            $res = Test-AvdUserTwinManifestMitOnly -Manifest $m
            $res.IsValid | Should -BeFalse
            ($res.Errors -join ' ') | Should -Match 'Non-OSS binary disallowed'
        }
    }
}

Describe 'ConvertTo-AvdUserTwinMitOnlyCsproj' {
    BeforeAll {
        $script:SampleCsproj = @'
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFrameworks>net11.0;net11.0-windows</TargetFrameworks>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="CommandLineParser" Version="2.9.1" />
    <PackageReference Include="Selenium.WebDriver" Version="4.49.0" />
    <PackageReference Include="Microsoft.Office.Interop.Outlook" Version="15.0.4797.1004">
      <EmbedInteropTypes>true</EmbedInteropTypes>
    </PackageReference>
    <PackageReference Include="AutoItX.Dotnet.Latest">
      <Version>3.3.16.1</Version>
    </PackageReference>
  </ItemGroup>
  <ItemGroup>
    <Reference Include="Interop.Redemption">
      <HintPath>lib\Interop.Redemption.dll</HintPath>
      <EmbedInteropTypes>True</EmbedInteropTypes>
    </Reference>
  </ItemGroup>
  <ItemGroup>
    <Reference Include="Interop.AutoItX3Lib">
      <HintPath>lib\Interop.AutoItX3Lib.dll</HintPath>
      <EmbedInteropTypes>True</EmbedInteropTypes>
    </Reference>
  </ItemGroup>
  <ItemGroup>
    <Content Include="config\application.json">
      <CopyToOutputDirectory>Always</CopyToOutputDirectory>
    </Content>
    <Content Include="lib\Redemption.dll">
      <CopyToOutputDirectory>Always</CopyToOutputDirectory>
    </Content>
    <Content Include="lib\Redemption64.dll">
      <CopyToOutputDirectory>Always</CopyToOutputDirectory>
    </Content>
  </ItemGroup>
</Project>
'@
    }

    It 'strips non-OSS packages, references, and DLL content while preserving MIT packages, OutlookHelper.cs, and EmailContent.cs' {
        $res = ConvertTo-AvdUserTwinMitOnlyCsproj -CsprojXml $script:SampleCsproj
        $res.RemovedPackages | Should -Contain 'AutoItX.Dotnet.Latest'
        $res.RemovedPackages | Should -Contain 'Microsoft.Office.Interop.Outlook'
        $res.RemovedReferences | Should -Contain 'Interop.Redemption'
        $res.RemovedReferences | Should -Contain 'Interop.AutoItX3Lib'
        $res.RemovedContent | Should -Contain 'lib\Redemption.dll'
        $res.RemovedContent | Should -Contain 'lib\Redemption64.dll'
        $res.ExcludedCompileFiles | Should -Contain 'Handlers\Outlook.cs'
        $res.ExcludedCompileFiles | Should -Contain 'Handlers\Outlookv2.cs'
        $res.ExcludedCompileFiles | Should -Contain 'Handlers\Rdp.cs'
        $res.ExcludedCompileFiles | Should -Contain 'Infrastructure\Email\RedemptionLoader.cs'
        $res.ExcludedCompileFiles | Should -Not -Contain 'Infrastructure\Email\EmailContent.cs'
        $res.ExcludedCompileFiles | Should -Not -Contain 'Handlers\OutlookHelper.cs'
        $res.CsprojXml | Should -Match 'CommandLineParser'
        $res.CsprojXml | Should -Match 'Selenium\.WebDriver'
        $res.CsprojXml | Should -Not -Match 'Redemption\.dll'
        $res.CsprojXml | Should -Not -Match 'Redemption64\.dll'
        $res.CsprojXml | Should -Not -Match 'AutoItX\.Dotnet'
        $res.CsprojXml | Should -Not -Match 'OutlookHelper\.cs'
    }
}

Describe 'ConvertTo-AvdUserTwinMitOnlyEmailContent' {
    BeforeAll {
        $script:SampleEmailContentCs = @'
namespace Ghosts.Client.Universal.Infrastructure.Email;

public class EmailContentManager
{
    public string Subject { private set; get; }
}

public class EmailReplyManager
{
    public string Reply { private set; get; }

    public Microsoft.Office.Interop.Outlook.MailItem CreateReply(Microsoft.Office.Interop.Outlook.MailItem original, string from)
    {
        var reply = original.Reply();
        try
        {
            // Braces inside comments { } and strings "{ }" must not terminate scan early.
            var quote = RedemptionLoader.new_SafeMailItem();
            quote.Item = reply;
            var marker = "{ not a close brace }";
            reply.Body = marker;
            return reply;
        }
        catch
        {
            reply.Delete();
            throw;
        }
    }

    internal static string InsertIntoHtmlBody(string html, string text)
    {
        return html + text;
    }

    public EmailReplyManager()
    {
        Reply = string.Empty;
    }
}

internal class EmailContent { public string Id { get; set; } }
internal class EmailReply { public string Reply { get; set; } }
'@
    }

    It 'strips CreateReply while preserving MIT email content helpers' {
        $res = ConvertTo-AvdUserTwinMitOnlyEmailContent -SourceCode $script:SampleEmailContentCs
        $res.RemovedMethods | Should -Contain 'EmailReplyManager.CreateReply'
        $res.SourceCode | Should -Match 'public class EmailContentManager'
        $res.SourceCode | Should -Match 'public EmailReplyManager\(\)'
        $res.SourceCode | Should -Match 'internal static string InsertIntoHtmlBody'
        $res.SourceCode | Should -Match 'internal class EmailContent'
        $res.SourceCode | Should -Match 'internal class EmailReply'
        $res.SourceCode | Should -Not -Match 'CreateReply'
        $res.SourceCode | Should -Not -Match 'Redemption'
        $res.SourceCode | Should -Not -Match 'Microsoft\.Office\.Interop\.Outlook'
    }

    It 'fails closed on residual Redemption or Outlook references, missing signature, or unbalanced braces' {
        $residual = $script:SampleEmailContentCs + "`n// RedemptionLoader leftover`n"
        { ConvertTo-AvdUserTwinMitOnlyEmailContent -SourceCode $residual } | Should -Throw '*residual Redemption or Outlook Interop*'

        { ConvertTo-AvdUserTwinMitOnlyEmailContent -SourceCode 'public class Empty { }' } | Should -Throw '*Could not locate*'

        $unbalanced = "public class X {`n    public Microsoft.Office.Interop.Outlook.MailItem CreateReply(object a) {`n        return null;`n"
        { ConvertTo-AvdUserTwinMitOnlyEmailContent -SourceCode $unbalanced } | Should -Throw '*Unbalanced braces*'
    }
}

Describe 'Build-AvdUserTwinGhosts.ps1' {
    BeforeAll {
        $script:BuildScript = Join-Path $script:RepoRoot 'packaging' 'federalavd' 'Build-AvdUserTwinGhosts.ps1'
        $script:SampleCsproj = @'
<Project Sdk="Microsoft.NET.Sdk">
  <ItemGroup>
    <PackageReference Include="CommandLineParser" Version="2.9.1" />
    <PackageReference Include="Microsoft.Office.Interop.Outlook" Version="15.0.4797.1004" />
    <PackageReference Include="AutoItX.Dotnet.Latest" Version="3.3.16.1" />
  </ItemGroup>
  <ItemGroup>
    <Reference Include="Interop.Redemption"><HintPath>lib\Interop.Redemption.dll</HintPath></Reference>
    <Reference Include="Interop.AutoItX3Lib"><HintPath>lib\Interop.AutoItX3Lib.dll</HintPath></Reference>
  </ItemGroup>
  <ItemGroup>
    <Content Include="lib\Redemption.dll" />
    <Content Include="lib\Redemption64.dll" />
  </ItemGroup>
</Project>
'@
        function New-FakeGhostsSource {
            param([string]$Root, [string]$LicenseBody = "MIT License`nPermission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the ""Software""), to deal in the Software without restriction.")
            $clientDir = Join-Path $Root 'src\Ghosts.Client.Universal'
            $libDir = Join-Path $clientDir 'lib'
            $emailDir = Join-Path $clientDir 'Infrastructure\Email'
            New-Item -ItemType Directory -Path $libDir, $emailDir -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $Root 'LICENSE.md') -Value $LicenseBody -Encoding ascii
            Set-Content -LiteralPath (Join-Path $clientDir 'Ghosts.Client.Universal.csproj') -Value $script:SampleCsproj -Encoding ascii
            Set-Content -LiteralPath (Join-Path $libDir 'Redemption.dll') -Value 'non-oss' -Encoding ascii
            Set-Content -LiteralPath (Join-Path $libDir 'Redemption64.dll') -Value 'non-oss' -Encoding ascii
            $fakeEmailCs = @"
namespace Ghosts.Client.Universal.Infrastructure.Email;
public class EmailReplyManager
{
    public Microsoft.Office.Interop.Outlook.MailItem CreateReply(Microsoft.Office.Interop.Outlook.MailItem original, string from)
    {
        return RedemptionLoader.new_SafeMailItem();
    }
    public EmailReplyManager() { }
}
"@
            Set-Content -LiteralPath (Join-Path $emailDir 'EmailContent.cs') -Value $fakeEmailCs -Encoding ascii
        }
    }

    It 'supports -DryRunTrimOnly without mutating source directory or invoking dotnet' {
        $fakeSrc = Join-Path $TestDrive 'ghosts-dryrun-src'
        $dryOut = Join-Path $TestDrive 'ghosts-dryrun-out'
        New-FakeGhostsSource -Root $fakeSrc

        $res = & $script:BuildScript -SourceDirectory $fakeSrc -OutputPath $dryOut -DryRunTrimOnly
        $res.LicenseVerified | Should -BeTrue
        $res.BuildProfile | Should -Be 'mit-only'
        Test-Path -LiteralPath $res.TrimmedCsprojPath | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $fakeSrc 'src\Ghosts.Client.Universal\lib\Redemption64.dll') | Should -BeTrue
        (Get-Content -LiteralPath (Join-Path $fakeSrc 'src\Ghosts.Client.Universal\Infrastructure\Email\EmailContent.cs') -Raw) | Should -Match 'CreateReply'
    }

    It 'stages offline application.json, upstream license, and MIT-only manifest via mocked DotnetExecutor' {
        $fakeSrc = Join-Path $TestDrive 'ghosts-build-src'
        $buildOut = Join-Path $TestDrive 'ghosts-build-out'
        New-FakeGhostsSource -Root $fakeSrc

        $captured = @{ StagedEmailContent = '' }
        $mockDotnet = {
            param($proj, $pubDir, $tfm, $rid, $cfg)
            $null = $tfm; $null = $rid; $null = $cfg
            $stagedEmail = Join-Path (Split-Path -Parent $proj) 'Infrastructure\Email\EmailContent.cs'
            $captured.StagedEmailContent = Get-Content -LiteralPath $stagedEmail -Raw
            $cfgDir = Join-Path $pubDir 'config'
            New-Item -ItemType Directory -Path $cfgDir -Force | Out-Null
            Set-Content -LiteralPath (Join-Path $pubDir 'ghosts.exe') -Value 'fake-binary' -Encoding ascii
            Set-Content -LiteralPath (Join-Path $cfgDir 'application.json') -Value '{"Sockets":{"IsEnabled":true}}' -Encoding ascii
            Set-Content -LiteralPath (Join-Path $cfgDir 'application.example.yaml') -Value 'stale' -Encoding ascii
        }.GetNewClosure()

        $res = & $script:BuildScript -SourceDirectory $fakeSrc -OutputPath $buildOut -DotnetExecutor $mockDotnet
        $res.BuildProfile | Should -Be 'mit-only'
        $captured.StagedEmailContent | Should -Not -Match 'CreateReply'
        $captured.StagedEmailContent | Should -Not -Match 'Redemption'
        $captured.StagedEmailContent | Should -Match 'public EmailReplyManager\(\)'
        (Get-Content -LiteralPath (Join-Path $fakeSrc 'src\Ghosts.Client.Universal\Infrastructure\Email\EmailContent.cs') -Raw) | Should -Match 'CreateReply'
        Test-Path -LiteralPath (Join-Path $buildOut 'UPSTREAM-GHOSTS-LICENSE.md') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $buildOut 'config\application.example.yaml') | Should -BeFalse

        $stagedCfg = Get-Content -LiteralPath (Join-Path $buildOut 'config\application.json') -Raw | ConvertFrom-Json
        (Test-AvdUserTwinConfig -Config $stagedCfg).IsValid | Should -BeTrue

        $manifest = Get-Content -LiteralPath $res.ManifestPath -Raw | ConvertFrom-Json
        (Test-AvdUserTwinManifestMitOnly -Manifest $manifest).IsValid | Should -BeTrue
    }

    It 'fails closed when non-OSS DLL leaks into publish output or LICENSE.md is not MIT' {
        $badSrc = Join-Path $TestDrive 'ghosts-bad-license'
        New-FakeGhostsSource -Root $badSrc -LicenseBody 'Proprietary License'
        { & $script:BuildScript -SourceDirectory $badSrc -OutputPath (Join-Path $TestDrive 'bad-lic-out') -DryRunTrimOnly } | Should -Throw '*MIT permission grant*'

        $leakSrc = Join-Path $TestDrive 'ghosts-leak-src'
        $leakOut = Join-Path $TestDrive 'ghosts-leak-out'
        New-FakeGhostsSource -Root $leakSrc
        $leakDotnet = {
            param($proj, $pubDir, $tfm, $rid, $cfg)
            $null = $proj; $null = $tfm; $null = $rid; $null = $cfg
            Set-Content -LiteralPath (Join-Path $pubDir 'ghosts.exe') -Value 'fake-binary' -Encoding ascii
            Set-Content -LiteralPath (Join-Path $pubDir 'AutoItX3_x64.dll') -Value 'leaked' -Encoding ascii
        }
        { & $script:BuildScript -SourceDirectory $leakSrc -OutputPath $leakOut -DotnetExecutor $leakDotnet } | Should -Throw '*non-OSS binary leaked*'
        Test-Path -LiteralPath $leakOut | Should -BeFalse
    }
}

Describe 'Invoke-AvdUserTwinWorkload.ps1' {
    BeforeAll {
        $script:WorkloadScript = Join-Path $script:RepoRoot 'scripts' 'twin' 'Invoke-AvdUserTwinWorkload.ps1'
        $script:MockPerfSampler = {
            param($Paths)
            $null = $Paths
            return @(
                [pscustomobject]@{ CounterPath = '\User Input Delay per Session(1)\Max Input Delay'; InstanceName = '1'; CookedValue = 18.0 },
                [pscustomobject]@{ CounterPath = '\User Input Delay per Process(1:100)\Max Input Delay'; InstanceName = '1:100'; CookedValue = 22.0 },
                [pscustomobject]@{ CounterPath = '\User Input Delay per Session(1)\Max Input Delay'; InstanceName = '1'; CookedValue = 24.0 },
                [pscustomobject]@{ CounterPath = '\User Input Delay per Process(1:100)\Max Input Delay'; InstanceName = '1:100'; CookedValue = 28.0 }
            )
        }

        function New-MockPerfMonSampler {
            param(
                [Parameter(Mandatory)][int]$SampleCount,
                [double]$CookedValue = 25.0
            )
            $count = $SampleCount
            $val = $CookedValue
            return {
                if ($count -le 0) { return @() }
                $rows = [System.Collections.Generic.List[object]]::new()
                for ($i = 0; $i -lt $count; $i++) {
                    $rows.Add([pscustomobject]@{ CounterPath = '\User Input Delay per Session(1)\Max Input Delay'; InstanceName = '1'; CookedValue = $val })
                    $rows.Add([pscustomobject]@{ CounterPath = '\User Input Delay per Process(1:100)\Max Input Delay'; InstanceName = '1:100'; CookedValue = $val })
                }
                return $rows.ToArray()
            }.GetNewClosure()
        }

        $script:MockOkStep = {
            param($exe, $argList, $timeoutSec, $workDir, $stopFile)
            $null = $exe; $null = $argList; $null = $timeoutSec; $null = $workDir; $null = $stopFile
            return [pscustomobject]@{ ExitCode = 0; TimedOut = $false; StdinClosed = $true; DurationMs = 150.0; Stdout = '{"success":true}'; Stderr = ''; JobObjectUsed = $true }
        }
    }

    It 'runs deterministic OneShot steps without browsers, records right-censored timeouts, and round-trips through C25 v2' {
        $scratch = Join-Path $TestDrive 'twin-scratch-oneshot'
        $outJson = Join-Path $TestDrive 'twin-out\measured.json'
        $state = @{
            StepCallIndex = 0
            SeenHandlers  = [System.Collections.Generic.List[string]]::new()
        }

        $mockStep = {
            param($exe, $argList, $timeoutSec, $workDir, $stopFile)
            $null = $exe; $null = $timeoutSec; $null = $workDir; $null = $stopFile
            $state.StepCallIndex++
            $hIdx = [array]::IndexOf($argList, '--handle')
            if ($hIdx -ge 0) { $state.SeenHandlers.Add([string]$argList[$hIdx + 1]) }
            if ($state.StepCallIndex -eq 3) {
                return [pscustomobject]@{ ExitCode = -1; TimedOut = $true; StdinClosed = $true; DurationMs = 30005.0; Stdout = ''; Stderr = ''; JobObjectUsed = $true }
            }
            return [pscustomobject]@{ ExitCode = 0; TimedOut = $false; StdinClosed = $true; DurationMs = (100.0 * $state.StepCallIndex); Stdout = '{"success":true}'; Stderr = ''; JobObjectUsed = $true }
        }.GetNewClosure()

        $measured = & $script:WorkloadScript `
            -ProfileId 'multisession-density' `
            -Persona 'medium' `
            -ExecutionMode 'OneShot' `
            -SessionSid 'S-1-5-21-1000-2000-3000-5001' `
            -ScratchRoot $scratch `
            -StepCount 5 `
            -Seed 123 `
            -StepTimeoutSec 30 `
            -PerfMonSampleCount 2 `
            -PerfMonSampleIntervalMs 100 `
            -SampleHostsCount 1 `
            -SampleSessionsCount 2 `
            -OutputPath $outJson `
            -StepExecutor $mockStep `
            -PerfMonSampler $script:MockPerfSampler `
            -CleanupScratch

        $state.SeenHandlers.Count | Should -Be 5
        $state.SeenHandlers | Should -Not -Contain 'browseredge'
        $measured.metrics.actionLatencyMs.n | Should -Be 5
        $measured.metrics.actionLatencyMs.censoredCount | Should -Be 1
        $measured.metrics.actionLatencyMs.censoredLowerBound | Should -Be 30000
        $measured.metrics.actionLatencyMs.stepTimeoutSec | Should -Be 30
        $measured.metrics.stepSuccessRatePct | Should -Be 80.0
        $measured.metrics.stepTimeoutRatePct | Should -Be 20.0
        $measured.metrics.inputDelayMs.n | Should -Be 2
        $measured.extensions.generator.kind | Should -Be 'user-twin'
        $measured.telemetryIntegrity.allLogsUsed | Should -BeFalse
        $measured.gate | Should -Be 'insufficient'

        $rawOut = Get-Content -LiteralPath $outJson -Raw
        $rawOut | Should -Not -Match 'S-1-5-21'
        Test-Path -LiteralPath (Join-Path $scratch 'S-1-5-21-1000-2000-3000-5001') | Should -BeFalse

        $c25 = Invoke-AvdBenchmarkProfile `
            -ProfileId 'multisession-density' `
            -Mode 'SandboxBatch' `
            -SandboxBatchApproval 'go batch twin-test $1.00' `
            -MeasuredDataPath $outJson

        $val = Test-AvdBenchmarkResult -InputObject $c25
        $val.IsValid | Should -BeTrue -Because ($val.Errors -join '; ')
        $c25.extensions.generator.kind | Should -Be 'user-twin'
        $c25.profile.manifestCommit | Should -Be '5f630d870c1759727d8d20e44ecc7d0e34e9236c'
        $c25.telemetryIntegrity.dailyCapTruncated | Should -BeFalse
        $c25.metrics.actionLatencyMs.censoredCount | Should -Be 1
    }

    It 'rejects -AllowBrowserHandlers without -BrowserPreflightPassed' {
        { & $script:WorkloadScript `
            -Persona 'light' `
            -AllowBrowserHandlers `
            -OutputPath (Join-Path $TestDrive 'no-preflight.json') `
            -StepExecutor { param($a,$b,$c,$d,$e) [pscustomobject]@{ ExitCode = 0; TimedOut = $false; DurationMs = 10; Stdout = ''; Stderr = '' } } `
            -PerfMonSampler $script:MockPerfSampler
        } | Should -Throw '*BrowserPreflightPassed*'
    }

    It 'stages config, timeline, and stop.txt in Timeline mode and cleans scratch on -CleanupScratch' {
        $scratch = Join-Path $TestDrive 'twin-scratch-tl'
        $outJson = Join-Path $TestDrive 'twin-out-tl\measured.json'
        $obs = @{
            StopExists = $false
            CfgExists  = $false
        }

        $mockTl = {
            param($exe, $argList, $timeoutSec, $workDir, $stopFile)
            $null = $exe; $null = $argList; $null = $timeoutSec
            $obs.StopExists = (Test-Path -LiteralPath $stopFile -PathType Leaf)
            $obs.CfgExists = (Test-Path -LiteralPath (Join-Path $workDir 'config\application.json') -PathType Leaf)
            return [pscustomobject]@{ ExitCode = 0; TimedOut = $false; StdinClosed = $true; DurationMs = 1500.0; Stdout = ''; Stderr = ''; JobObjectUsed = $true }
        }.GetNewClosure()

        $measured = & $script:WorkloadScript `
            -ProfileId 'multisession-density' `
            -Persona 'light' `
            -ExecutionMode 'Timeline' `
            -SessionSid 'session-tl-01' `
            -ScratchRoot $scratch `
            -RunDurationSec 15 `
            -PerfMonSampleCount 2 `
            -PerfMonSampleIntervalMs 100 `
            -OutputPath $outJson `
            -StepExecutor $mockTl `
            -PerfMonSampler $script:MockPerfSampler `
            -CleanupScratch

        $obs.StopExists | Should -BeTrue
        $obs.CfgExists | Should -BeTrue
        $measured.metrics.actionLatencyMs.n | Should -Be 1
        $measured.metrics.actionLatencyMs.censoredCount | Should -Be 0
        $measured.gate | Should -Be 'insufficient'
        Test-Path -LiteralPath (Join-Path $scratch 'session-tl-01') | Should -BeFalse
    }

    It 'forwards -AllowEmptySampleForTest only when -AllowEmptyInputDelay is set and round-trips through C25 v2' {
        $emptySampler = New-MockPerfMonSampler -SampleCount 0
        {
            & $script:WorkloadScript `
                -ProfileId 'multisession-density' `
                -Persona 'light' `
                -ExecutionMode 'OneShot' `
                -SessionSid 'session-empty-fail' `
                -ScratchRoot (Join-Path $TestDrive 'twin-scratch-empty-fail') `
                -StepCount 2 `
                -OutputPath (Join-Path $TestDrive 'twin-out-empty-fail\measured.json') `
                -StepExecutor $script:MockOkStep `
                -PerfMonSampler $emptySampler `
                -CleanupScratch
        } | Should -Throw '*empty series*'

        $outJson = Join-Path $TestDrive 'twin-out-empty-ok\measured.json'
        $measured = & $script:WorkloadScript `
            -ProfileId 'multisession-density' `
            -Persona 'light' `
            -ExecutionMode 'OneShot' `
            -SessionSid 'session-empty-ok' `
            -ScratchRoot (Join-Path $TestDrive 'twin-scratch-empty-ok') `
            -StepCount 2 `
            -WindowHours 0.25 `
            -AllowEmptyInputDelay `
            -OutputPath $outJson `
            -StepExecutor $script:MockOkStep `
            -PerfMonSampler $emptySampler `
            -CleanupScratch

        $measured.metrics.Contains('inputDelayMs') | Should -BeFalse
        $measured.telemetryIntegrity.allLogsUsed | Should -BeFalse
        $measured.gate | Should -Be 'insufficient'

        $c25 = Invoke-AvdBenchmarkProfile `
            -ProfileId 'multisession-density' `
            -Mode 'SandboxBatch' `
            -SandboxBatchApproval 'go batch twin-empty $1.00' `
            -MeasuredDataPath $outJson
        $val = Test-AvdBenchmarkResult -InputObject $c25
        $val.IsValid | Should -BeTrue -Because ($val.Errors -join '; ')
        $c25.verdict.experienceGate | Should -Be 'insufficient'
    }

    It 'aligns experienceGate with C25 compute_experience_gate for <Profile> (n=<SampleN>, p95=<P95>, window=<WindowHrs>)' -TestCases @(
        @{ Profile = 'multisession-density'; SampleN = 20; P95 = 45.0;  WindowHrs = 0.25; ExpectedGate = 'pass' },
        @{ Profile = 'multisession-density'; SampleN = 20; P95 = 120.0; WindowHrs = 0.25; ExpectedGate = 'fail' },
        @{ Profile = 'multisession-density'; SampleN = 19; P95 = 45.0;  WindowHrs = 0.25; ExpectedGate = 'insufficient' },
        @{ Profile = 'multisession-density'; SampleN = 20; P95 = 45.0;  WindowHrs = 0.1;  ExpectedGate = 'insufficient' },
        @{ Profile = 'host-logon-storm';     SampleN = 20; P95 = 45.0;  WindowHrs = 0.25; ExpectedGate = 'insufficient' }
    ) {
        param($Profile, $SampleN, $P95, $WindowHrs, $ExpectedGate)
        $sampler = New-MockPerfMonSampler -SampleCount $SampleN -CookedValue $P95
        $outJson = Join-Path $TestDrive "gate-$Profile-$SampleN-$P95-$WindowHrs\measured.json"
        $measured = & $script:WorkloadScript `
            -ProfileId $Profile `
            -Persona 'light' `
            -ExecutionMode 'OneShot' `
            -SessionSid "gate-$SampleN" `
            -ScratchRoot (Join-Path $TestDrive "scr-gate-$Profile-$SampleN-$P95-$WindowHrs") `
            -StepCount 2 `
            -WindowHours $WindowHrs `
            -OutputPath $outJson `
            -StepExecutor $script:MockOkStep `
            -PerfMonSampler $sampler `
            -CleanupScratch

        $measured.gate | Should -Be $ExpectedGate
        $measured.telemetryIntegrity.allLogsUsed | Should -BeFalse
    }

    It 'handles Timeline ExitCode=-1 with stop.txt <StopState> cleanly' -TestCases @(
        @{ StopState = 'NonEmpty'; ExpectedSuccess = 100.0; ExpectTimeoutMetric = $true },
        @{ StopState = 'Empty';    ExpectedSuccess = 0.0;   ExpectTimeoutMetric = $false },
        @{ StopState = 'Absent';   ExpectedSuccess = 0.0;   ExpectTimeoutMetric = $false }
    ) {
        param($StopState, $ExpectedSuccess, $ExpectTimeoutMetric)
        $state = $StopState
        $mockTlExit = {
            param($exe, $argList, $timeoutSec, $workDir, $stopFile)
            $null = $exe; $null = $argList; $null = $timeoutSec; $null = $workDir
            if ($state -eq 'NonEmpty') {
                Set-Content -LiteralPath $stopFile -Value 'stop' -Encoding ascii
            } elseif ($state -eq 'Absent' -and (Test-Path -LiteralPath $stopFile)) {
                Remove-Item -LiteralPath $stopFile -Force
            }
            return [pscustomobject]@{ ExitCode = -1; TimedOut = $false; StdinClosed = $true; DurationMs = 1500.0; Stdout = ''; Stderr = ''; JobObjectUsed = $true }
        }.GetNewClosure()

        $outJson = Join-Path $TestDrive "tl-stop-$StopState\measured.json"
        $measured = & $script:WorkloadScript `
            -ProfileId 'multisession-density' `
            -Persona 'light' `
            -ExecutionMode 'Timeline' `
            -SessionSid "tl-stop-$StopState" `
            -ScratchRoot (Join-Path $TestDrive "scr-tl-stop-$StopState") `
            -RunDurationSec 15 `
            -AllowEmptyInputDelay `
            -OutputPath $outJson `
            -StepExecutor $mockTlExit `
            -PerfMonSampler (New-MockPerfMonSampler -SampleCount 0) `
            -CleanupScratch

        $measured.metrics.stepSuccessRatePct | Should -Be $ExpectedSuccess
        $measured.metrics.actionLatencyMs.censoredCount | Should -Be 0
        $measured.metrics.Contains('stepTimeoutRatePct') | Should -Be $ExpectTimeoutMetric
        if ($ExpectTimeoutMetric) {
            $measured.metrics.stepTimeoutRatePct | Should -Be 0.0
        }
    }

    It 'omits stepTimeoutRatePct on non-timeout step failure and emits complementary timeout rate on timeouts' {
        $failIdx = @{ N = 0 }
        $mockFailStep = {
            param($exe, $argList, $timeoutSec, $workDir, $stopFile)
            $null = $exe; $null = $argList; $null = $timeoutSec; $null = $workDir; $null = $stopFile
            $failIdx.N++
            $code = if ($failIdx.N -eq 1) { 1 } else { 0 }
            return [pscustomobject]@{ ExitCode = $code; TimedOut = $false; StdinClosed = $true; DurationMs = 100.0; Stdout = ''; Stderr = ''; JobObjectUsed = $true }
        }.GetNewClosure()

        $failOut = Join-Path $TestDrive 'oneshot-nontimeout-fail\measured.json'
        $failMeasured = & $script:WorkloadScript `
            -ProfileId 'multisession-density' `
            -Persona 'light' `
            -ExecutionMode 'OneShot' `
            -SessionSid 'oneshot-nt-fail' `
            -ScratchRoot (Join-Path $TestDrive 'scr-nt-fail') `
            -StepCount 4 `
            -AllowEmptyInputDelay `
            -OutputPath $failOut `
            -StepExecutor $mockFailStep `
            -PerfMonSampler (New-MockPerfMonSampler -SampleCount 0) `
            -CleanupScratch

        $failMeasured.metrics.stepSuccessRatePct | Should -Be 75.0
        $failMeasured.metrics.actionLatencyMs.censoredCount | Should -Be 0
        $failMeasured.metrics.Contains('stepTimeoutRatePct') | Should -BeFalse

        $c25 = Invoke-AvdBenchmarkProfile `
            -ProfileId 'multisession-density' `
            -Mode 'SandboxBatch' `
            -SandboxBatchApproval 'go batch twin-nt-fail $1.00' `
            -MeasuredDataPath $failOut
        (Test-AvdBenchmarkResult -InputObject $c25).IsValid | Should -BeTrue

        $toIdx = @{ N = 0 }
        $mockTimeoutStep = {
            param($exe, $argList, $timeoutSec, $workDir, $stopFile)
            $null = $exe; $null = $argList; $null = $timeoutSec; $null = $workDir; $null = $stopFile
            $toIdx.N++
            if ($toIdx.N -eq 2) {
                return [pscustomobject]@{ ExitCode = -1; TimedOut = $true; StdinClosed = $true; DurationMs = 10000.0; Stdout = ''; Stderr = ''; JobObjectUsed = $true }
            }
            return [pscustomobject]@{ ExitCode = 0; TimedOut = $false; StdinClosed = $true; DurationMs = 100.0; Stdout = '{"success":true}'; Stderr = ''; JobObjectUsed = $true }
        }.GetNewClosure()

        $toMeasured = & $script:WorkloadScript `
            -ProfileId 'multisession-density' `
            -Persona 'light' `
            -ExecutionMode 'OneShot' `
            -SessionSid 'oneshot-to-comp' `
            -ScratchRoot (Join-Path $TestDrive 'scr-to-comp') `
            -StepCount 3 `
            -StepTimeoutSec 10 `
            -AllowEmptyInputDelay `
            -OutputPath (Join-Path $TestDrive 'oneshot-to-comp\measured.json') `
            -StepExecutor $mockTimeoutStep `
            -PerfMonSampler (New-MockPerfMonSampler -SampleCount 0) `
            -CleanupScratch

        $toMeasured.metrics.stepSuccessRatePct | Should -Be 66.7
        $toMeasured.metrics.stepTimeoutRatePct | Should -Be 33.3
        [Math]::Round($toMeasured.metrics.stepSuccessRatePct + $toMeasured.metrics.stepTimeoutRatePct, 1) | Should -Be 100.0
    }
}

Describe 'Resolve-AvdUserTwinPaths' {
    It 'splits harness scratch outside FSLogix and opts into LocalAppData only when requested' {
        $base = Resolve-AvdUserTwinPaths -SessionSid 'S-1-5-21-test-1001' -ScratchRoot 'C:\AvdBmTmp' -LocalAppDataRoot 'C:\Users\lab\AppData\Local'
        $base.HarnessDir | Should -Match 'AvdBmTmp[\\/]S-1-5-21-test-1001$'
        $base.StopFilePath | Should -Match 'config[\\/]stop\.txt$'
        $base.FslogixWorkDir | Should -BeNullOrEmpty

        $soak = Resolve-AvdUserTwinPaths -SessionSid 'S-1-5-21-test-1001' -ScratchRoot 'C:\AvdBmTmp' -LocalAppDataRoot 'C:\Users\lab\AppData\Local' -EnableFslogixSoak
        $soak.FslogixWorkDir | Should -Match 'AvdBenchmarkTwin$'

        { Resolve-AvdUserTwinPaths -SessionSid '..\bad' } | Should -Throw '*Unsafe SessionSid*'
    }
}

Describe 'Install-AvdBenchmarkGuest.ps1 & New-AvdBenchmarkOfflineBundle.ps1' {
    BeforeAll {
        $script:InstallerPath = Join-Path $script:RepoRoot 'packaging' 'federalavd' 'Install-AvdBenchmarkGuest.ps1'
        $script:BundlerPath = Join-Path $script:RepoRoot 'packaging' 'federalavd' 'New-AvdBenchmarkOfflineBundle.ps1'
    }

    It 'declares ReadAndExecute ACL grant with default BUILTIN\Users and optional -SessionUserGroup' {
        $code = Get-Content -LiteralPath $script:InstallerPath -Raw
        $code | Should -Match 'ReadAndExecute'
        $code | Should -Match "BUILTIN\\Users"
        $code | Should -Match '\$SessionUserGroup'
        $code | Should -Match '\$UserProfilesRoot'
        $code | Should -Match "ghosts', 'msedgedriver', 'chromedriver"
    }

    It 'bundles user twin templates cleanly and blocks non-OSS DLLs unless overridden' {
        $bundleDir = Join-Path $TestDrive 'twin-bundle'
        $out = & $script:BundlerPath -OutputPath $bundleDir -IncludeUserTwinTemplates
        $out.FileCount | Should -BeGreaterOrEqual 11
        Import-Module (Join-Path $script:RepoRoot 'scripts' 'AvdBenchmarkV2.psm1') -Force
        $prov = Test-AvdV2ManifestProvenance -RootPath $bundleDir -ManifestPath $out.ManifestPath
        $prov.IsValid | Should -BeTrue -Because ($prov.Errors -join '; ')

        $manifest = Get-Content -LiteralPath $out.ManifestPath -Raw | ConvertFrom-Json
        (Test-AvdUserTwinManifestMitOnly -Manifest $manifest).IsValid | Should -BeTrue

        $fakeRedemption = Join-Path $TestDrive 'Redemption64.dll'
        $fakeAutoIt = Join-Path $TestDrive 'AutoItX3.dll'
        Set-Content -LiteralPath $fakeRedemption -Value 'dummy' -Encoding ascii
        Set-Content -LiteralPath $fakeAutoIt -Value 'dummy' -Encoding ascii

        { & $script:BundlerPath -OutputPath (Join-Path $TestDrive 'bad-r') -AdditionalBinaryPaths @($fakeRedemption) } | Should -Throw '*Proprietary binary disallowed*'
        { & $script:BundlerPath -OutputPath (Join-Path $TestDrive 'bad-a') -AdditionalBinaryPaths @($fakeAutoIt) } | Should -Throw '*Non-OSS binary disallowed*'
    }

    It 'verifies bundle and uninstalls scratch and mock per-user LocalAppData folders cleanly' {
        $bundleDir = Join-Path $TestDrive 'verify-bundle'
        $installDir = Join-Path $TestDrive 'installed'
        $scratchDir = Join-Path $TestDrive 'scratch'
        $profilesDir = Join-Path $TestDrive 'Users'
        $userTwinDir = Join-Path $profilesDir 'labuser1\AppData\Local\AvdBenchmarkTwin'

        & $script:BundlerPath -OutputPath $bundleDir -IncludeUserTwinTemplates | Out-Null
        (& $script:InstallerPath -Action Verify -SourcePath $bundleDir) | Should -Be 'VERIFIED'

        New-Item -ItemType Directory -Path $installDir -Force | Out-Null
        New-Item -ItemType Directory -Path $scratchDir -Force | Out-Null
        New-Item -ItemType Directory -Path $userTwinDir -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $userTwinDir 'cache.dat') -Value 'tmp' -Encoding ascii

        (& $script:InstallerPath -Action Uninstall -InstallRoot $installDir -ScratchRoot $scratchDir -UserProfilesRoot $profilesDir) | Should -Be 'UNINSTALLED'
        Test-Path -LiteralPath $installDir | Should -BeFalse
        Test-Path -LiteralPath $scratchDir | Should -BeFalse
        Test-Path -LiteralPath $userTwinDir | Should -BeFalse
    }
}

Describe 'Invoke-AvdUserTwinWatchdog' {
    It 'closes stdin immediately so Console.ReadLine returns EOF without hanging' {
        $pwshExe = (Get-Process -Id $PID).Path
        $res = Invoke-AvdUserTwinWatchdog `
            -FilePath $pwshExe `
            -ArgumentList @('-NoLogo', '-NoProfile', '-Command', '$line = [Console]::ReadLine(); if ($null -eq $line) { Write-Output "EOF_OK"; exit 0 } else { exit 2 }') `
            -TimeoutSeconds 5

        $res.StdinClosed | Should -BeTrue
        $res.TimedOut | Should -BeFalse
        $res.ExitCode | Should -Be 0
        $res.Stdout | Should -Match 'EOF_OK'
        $res.DurationMs | Should -BeLessThan 5000
    }

    It 'kills a hung process cleanly when wall-clock timeout expires' {
        $pwshExe = (Get-Process -Id $PID).Path
        $stopFile = Join-Path $TestDrive 'watchdog-stop\stop.txt'
        $res = Invoke-AvdUserTwinWatchdog `
            -FilePath $pwshExe `
            -ArgumentList @('-NoLogo', '-NoProfile', '-Command', 'Start-Sleep -Seconds 30') `
            -TimeoutSeconds 1 `
            -StopFilePath $stopFile

        $res.TimedOut | Should -BeTrue
        $res.DurationMs | Should -BeLessThan 10000
        Test-Path -LiteralPath $stopFile | Should -BeTrue
    }

    It 'injects SE_OFFLINE and SE_AVOID_STATS by default to block Selenium Manager egress' {
        $pwshExe = (Get-Process -Id $PID).Path
        $res = Invoke-AvdUserTwinWatchdog `
            -FilePath $pwshExe `
            -ArgumentList @('-NoLogo', '-NoProfile', '-Command', 'Write-Output ("OFFLINE=" + $env:SE_OFFLINE + ";STATS=" + $env:SE_AVOID_STATS + ";CUSTOM=" + $env:AVD_TEST_KEY)') `
            -TimeoutSeconds 5 `
            -EnvironmentVariables @{ AVD_TEST_KEY = 'ok' }

        $res.TimedOut | Should -BeFalse
        $res.ExitCode | Should -Be 0
        $res.Stdout | Should -Match 'OFFLINE=true;STATS=true;CUSTOM=ok'
    }
}

Describe 'Offline WebDriver Staging (Phase 2b prep)' {
    It 'validates co-located msedgedriver.exe SHA-256 and major version and fails closed on mismatch or missing file' {
        $twinDir = Join-Path $TestDrive 'wd-stage'
        New-Item -ItemType Directory -Path $twinDir -Force | Out-Null
        $fakeExe = Join-Path $twinDir 'ghosts.exe'
        $fakeWd = Join-Path $twinDir 'msedgedriver.exe'
        Set-Content -LiteralPath $fakeExe -Value 'exe' -Encoding ascii

        $missing = Test-AvdUserTwinWebDriverStaging -TwinBinaryPath $fakeExe
        $missing.IsValid | Should -BeFalse
        ($missing.Errors -join ' ') | Should -Match 'not found'

        Set-Content -LiteralPath $fakeWd -Value 'driver-bytes' -Encoding ascii
        $goodSha = (Get-FileHash -LiteralPath $fakeWd -Algorithm SHA256).Hash.ToLowerInvariant()

        $ok = Test-AvdUserTwinWebDriverStaging `
            -TwinBinaryPath $fakeExe `
            -DriverFileName 'msedgedriver.exe' `
            -ExpectedSha256 $goodSha `
            -ExpectedBrowserMajorVersion 134 `
            -ActualDriverMajorVersion 134
        $ok.IsValid | Should -BeTrue
        $ok.Sha256 | Should -Be $goodSha
        $ok.DriverMajorVersion | Should -Be 134

        $badSha = Test-AvdUserTwinWebDriverStaging -TwinBinaryPath $fakeExe -ExpectedSha256 ('0' * 64)
        $badSha.IsValid | Should -BeFalse
        ($badSha.Errors -join ' ') | Should -Match 'SHA-256 mismatch'

        $badVer = Test-AvdUserTwinWebDriverStaging -TwinBinaryPath $fakeExe -ExpectedBrowserMajorVersion 134 -ActualDriverMajorVersion 133
        $badVer.IsValid | Should -BeFalse
        ($badVer.Errors -join ' ') | Should -Match 'major version mismatch'
    }

    It 'stages twin tree and msedgedriver.exe into offline bundle under 128-char paths and excludes driver launcher' {
        $bundlerPath = Join-Path $script:RepoRoot 'packaging' 'federalavd' 'New-AvdBenchmarkOfflineBundle.ps1'
        $twinSrc = Join-Path $TestDrive 'twin-pub'
        New-Item -ItemType Directory -Path (Join-Path $twinSrc 'config') -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $twinSrc 'ghosts.exe') -Value 'ghosts-bin' -Encoding ascii
        Set-Content -LiteralPath (Join-Path $twinSrc 'Microsoft.Extensions.Diagnostics.HealthChecks.Abstractions.dll') -Value 'dll-bin' -Encoding ascii
        Set-Content -LiteralPath (Join-Path $twinSrc 'config\application.json') -Value '{"HandlersIsEnabled":true}' -Encoding ascii
        Set-Content -LiteralPath (Join-Path $twinSrc 'manifest.sha256.json') -Value '{}' -Encoding ascii

        $wdSrc = Join-Path $TestDrive 'msedgedriver.exe'
        Set-Content -LiteralPath $wdSrc -Value 'edge-wd-bin' -Encoding ascii
        $wdSha = (Get-FileHash -LiteralPath $wdSrc -Algorithm SHA256).Hash.ToLowerInvariant()

        $bundleDir = Join-Path $TestDrive 'phase2b-bundle'
        $out = & $bundlerPath `
            -OutputPath $bundleDir `
            -IncludeUserTwinTemplates `
            -TwinBinaryDirectory $twinSrc `
            -WebDriverPath $wdSrc `
            -ExpectedWebDriverSha256 $wdSha

        Test-Path -LiteralPath (Join-Path $bundleDir 'twin\ghosts.exe') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $bundleDir 'twin\Microsoft.Extensions.Diagnostics.HealthChecks.Abstractions.dll') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $bundleDir 'twin\msedgedriver.exe') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $bundleDir 'twin\manifest.sha256.json') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $bundleDir 'scripts\twin\Invoke-AvdUserTwinLauncher.ps1') | Should -BeFalse

        $manifest = Get-Content -LiteralPath $out.ManifestPath -Raw | ConvertFrom-Json
        (Test-AvdUserTwinManifestMitOnly -Manifest $manifest -RequireWebDriver).IsValid | Should -BeTrue
        Import-Module (Join-Path $script:RepoRoot 'scripts' 'AvdBenchmarkV2.psm1') -Force
        $prov = Test-AvdV2ManifestProvenance -RootPath $bundleDir -ManifestPath $out.ManifestPath
        $prov.IsValid | Should -BeTrue -Because ($prov.Errors -join '; ')

        $badWdName = Join-Path $TestDrive 'wrongdriver.exe'
        Set-Content -LiteralPath $badWdName -Value 'x' -Encoding ascii
        { & $bundlerPath -OutputPath (Join-Path $TestDrive 'b-name') -WebDriverPath $badWdName } | Should -Throw '*must be msedgedriver.exe or chromedriver.exe*'
        { & $bundlerPath -OutputPath (Join-Path $TestDrive 'b-sha') -WebDriverPath $wdSrc -ExpectedWebDriverSha256 ('a' * 64) } | Should -Throw '*SHA-256 mismatch*'

        $longSub = Join-Path $twinSrc 'a\b\c\d\e\f\g'
        New-Item -ItemType Directory -Path $longSub -Force | Out-Null
        Set-Content -LiteralPath (Join-Path $longSub ('x' * 120 + '.dll')) -Value 'x' -Encoding ascii
        { & $bundlerPath -OutputPath (Join-Path $TestDrive 'b-long') -TwinBinaryDirectory $twinSrc } | Should -Throw '*128-character*'
    }

    It 'fails closed in real-mode browser workload when manifest or msedgedriver.exe is missing or tampered' {
        $workloadScript = Join-Path $script:RepoRoot 'scripts' 'twin' 'Invoke-AvdUserTwinWorkload.ps1'
        $binDir = Join-Path $TestDrive 'real-wd'
        New-Item -ItemType Directory -Path $binDir -Force | Out-Null
        $fakeExe = Join-Path $binDir 'ghosts.exe'
        Set-Content -LiteralPath $fakeExe -Value 'ghosts-bytes' -Encoding ascii
        $exeSha = (Get-FileHash -LiteralPath $fakeExe -Algorithm SHA256).Hash.ToLowerInvariant()

        # Missing manifest must fail closed when -AllowBrowserHandlers is set.
        {
            & $workloadScript `
                -Persona 'light' `
                -TwinBinaryPath $fakeExe `
                -ScratchRoot (Join-Path $TestDrive 'scr-no-man') `
                -AllowBrowserHandlers `
                -BrowserPreflightPassed `
                -OutputPath (Join-Path $TestDrive 'out-no-man.json')
        } | Should -Throw '*verified manifest.sha256.json*'

        # Manifest without msedgedriver.exe fails closed.
        $fakeWd = Join-Path $binDir 'msedgedriver.exe'
        Set-Content -LiteralPath $fakeWd -Value 'wd-bytes' -Encoding ascii
        $manifestPath = Join-Path $binDir 'manifest.sha256.json'
        $manifestObj = @{
            schema = 'avd-benchmark-manifest/v1'
            files  = @(
                @{ path = 'ghosts.exe'; sha256 = $exeSha },
                @{ path = 'msedgedriver.exe'; sha256 = ('f' * 64) }
            )
        }
        Set-Content -LiteralPath $manifestPath -Value ($manifestObj | ConvertTo-Json -Depth 4) -Encoding ascii

        {
            & $workloadScript `
                -Persona 'light' `
                -TwinBinaryPath $fakeExe `
                -ManifestPath $manifestPath `
                -ScratchRoot (Join-Path $TestDrive 'scr-bad-wd') `
                -AllowBrowserHandlers `
                -BrowserPreflightPassed `
                -OutputPath (Join-Path $TestDrive 'out-bad-wd.json')
        } | Should -Throw '*Offline WebDriver staging check failed*'
    }
}
