#requires -Version 7.2

<#
.SYNOPSIS
    Runs an AVD Tier 1 benchmark profile and writes a redacted, validated C25 (avd-benchmark-result/v2) JSON file.
.DESCRIPTION
    Supports the six Tier 1 profiles defined in avd-assess:
      - storage-fslogix-io
      - host-logon-storm
      - multisession-density
      - rpa-ui-responsiveness
      - control-plane-autoscale
      - bcdr-profile-recovery
    Enforces the family spend rule: any mode that provisions or starts cloud resources requires
    -SandboxBatchApproval "go batch <id> $<total>".
    Live modes (ExistingHostPool and SandboxBatch) fail closed unless real measured input is
    supplied via -MeasuredDataPath, -WorkspaceId, or -DiskSpdPath with -StorageTestDirectory.
    Offline fixture metrics are emitted strictly in -Mode OfflineFixture.
.PARAMETER ProfileId
    Benchmark profile identifier to run.
.PARAMETER WorkloadClass
    Workload class (light, medium, heavy, power, or n/a).
.PARAMETER VmSku
    Session host VM SKU.
.PARAMETER OsDiskType
    Session host OS disk type.
.PARAMETER EncryptionAtHost
    Whether encryption at host is enabled.
.PARAMETER WdotProfile
    Host optimization profile.
.PARAMETER DefenderCachePresealed
    Whether Defender cache is pre-sealed.
.PARAMETER FslogixExclusions
    FSLogix exclusion level (full, partial, or none).
.PARAMETER ProfileStorageSku
    Storage SKU for FSLogix profiles.
.PARAMETER RecoveryTier
    Recovery tier (R0, R1, or R2).
.PARAMETER Cloud
    Target Azure cloud profile (commercial, usgov, ussec, or usnat).
.PARAMETER JoinType
    Session host identity join type (entra-joined, hybrid-entra-joined, or ad-domain-joined).
.PARAMETER ProfileAuth
    FSLogix profile share authentication method (entra-kerberos, entra-kerberos-cloud-only, entra-kerberos-hybrid, ad-ds, entra-ds, storage-key, or none).
.PARAMETER NetworkEgress
    Session host outbound egress path (nat-gateway, azure-firewall, nva, default-outbound, public-ip, or private-link).
.PARAMETER SmbChannelEncryption
    SMB channel encryption posture for profile storage.
.PARAMETER OsImage
    Session host OS image identifier from the pinned C25 enum.
.PARAMETER IntuneEnrolled
    Whether session hosts are enrolled in Microsoft Intune.
.PARAMETER FederalAvdHandoffPath
    Optional path to a sanitized avd-federalavd-handoff/v1 JSON file used to populate environment fields.
.PARAMETER EmitV2Bundle
    Write a validated companion avd-benchmark-run/v2 JSON bundle alongside the C25 result.
.PARAMETER Mode
    Run mode (OfflineFixture, ExistingHostPool, or SandboxBatch).
.PARAMETER StartStoppedHosts
    Allow starting stopped hosts (requires -SandboxBatchApproval).
.PARAMETER SandboxBatchApproval
    Owner approval string for costed modes ("go batch <id> $<total>").
.PARAMETER BatchId
    Optional provenance batch identifier for sandbox or lab runs (matches ^[a-z0-9][a-z0-9-]{2,63}$).
.PARAMETER RunRecordRef
    Optional run-record reference for sandbox or lab runs (<repo>@<40-hex>#<run-id>).
.PARAMETER RawArtifactSha256
    Optional 64-character lowercase SHA-256 hex digest of the raw artifact bundle for sandbox or lab runs.
.PARAMETER BenchmarkCommit
    Optional 40-character lowercase SHA-1 commit of avd-benchmark stamped in profile.benchmarkCommit. Auto-detected from git HEAD when omitted.
.PARAMETER DiskSpdPath
    Optional path to diskspd executable.
.PARAMETER AllowedDiskSpdSha256
    Optional explicit SHA-256 hex digest allowlist for verifying DiskSpdPath.
.PARAMETER StorageTestDirectory
    Optional temporary directory for running Invoke-AvdStorageProbe.ps1 with DiskSpdPath in live storage-fslogix-io runs.
.PARAMETER MeasuredDataPath
    Optional path to real measured input (.xml DiskSpd output, .jsonl RpaWorker output, avd-benchmark-measured/v1 .json, or avd-linux-broker-telemetry/v1 .json).
.PARAMETER WorkspaceId
    Optional Log Analytics workspace GUID or ARM resource ID for live KQL-based profiles.
.PARAMETER HostPoolName
    Optional AVD host pool name filter applied to live Log Analytics KQL queries.
.PARAMETER WindowHours
    Lookback window in hours for live Log Analytics queries (1..168). Defaults to 2.
.PARAMETER OutputPath
    Directory for the JSON result file.
.PARAMETER EstateIndexRoot
    Optional path to a redacted C36 Estate RAG index directory. When supplied, writes a separate
    <result-id>.narrative.json sidecar (trust: data-not-instructions) beside <result-id>.json.
    Fails open across absent, stale, corrupt, incompatible-v2, timed-out, and degraded states.
    Canonical C25 outputs never depend on this parameter.
.PARAMETER PassThru
    Return the benchmark result object to the pipeline.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter()]
    [ValidateSet('storage-fslogix-io', 'host-logon-storm', 'multisession-density', 'rpa-ui-responsiveness', 'control-plane-autoscale', 'bcdr-profile-recovery')]
    [string]$ProfileId = 'multisession-density',

    [Parameter()]
    [ValidateSet('light', 'medium', 'heavy', 'power', 'n/a')]
    [string]$WorkloadClass = 'medium',

    [Parameter()]
    [string]$VmSku = 'Standard_E4s_v5',

    [Parameter()]
    [ValidateSet('Premium_LRS', 'Premium_ZRS', 'PremiumV2_LRS', 'StandardSSD_LRS', 'StandardSSD_ZRS', 'Standard_LRS', 'Ephemeral')]
    [string]$OsDiskType = 'Premium_LRS',

    [Parameter()]
    [bool]$EncryptionAtHost = $true,

    [Parameter()]
    [ValidateSet('avd-ops-reviewed-v1', 'wdot-default', 'none')]
    [string]$WdotProfile = 'avd-ops-reviewed-v1',

    [Parameter()]
    [bool]$DefenderCachePresealed = $true,

    [Parameter()]
    [ValidateSet('full', 'partial', 'none')]
    [string]$FslogixExclusions = 'full',

    [Parameter()]
    [ValidateSet('Premium_ZRS', 'Premium_LRS', 'Standard_ZRS', 'Standard_LRS', 'Standard_GZRS', 'Standard_GRS', 'StandardV2_LRS', 'StandardV2_ZRS', 'PremiumV2_LRS', 'PremiumV2_ZRS', 'ANF_Standard', 'ANF_Premium', 'ANF_Ultra', 'none')]
    [string]$ProfileStorageSku = 'Premium_ZRS',

    [Parameter()]
    [ValidateSet('R0', 'R1', 'R2')]
    [string]$RecoveryTier = 'R1',

    [Parameter()]
    [ValidateSet('commercial', 'usgov', 'ussec', 'usnat')]
    [string]$Cloud = 'commercial',

    [Parameter()]
    [ValidateSet('entra-joined', 'hybrid-entra-joined', 'ad-domain-joined')]
    [string]$JoinType = 'entra-joined',

    [Parameter()]
    [ValidateSet('entra-kerberos', 'entra-kerberos-cloud-only', 'entra-kerberos-hybrid', 'ad-ds', 'entra-ds', 'storage-key', 'none')]
    [string]$ProfileAuth = 'entra-kerberos',

    [Parameter()]
    [ValidateSet('nat-gateway', 'azure-firewall', 'nva', 'default-outbound', 'public-ip', 'private-link')]
    [string]$NetworkEgress = 'nat-gateway',

    [Parameter()]
    [ValidateSet('AES-128-GCM+AES-256-GCM', 'AES-256-GCM-only', 'includes-CCM', 'default', 'none')]
    [string]$SmbChannelEncryption = 'AES-128-GCM+AES-256-GCM',

    [Parameter()]
    [ValidateSet('win11-24h2-avd-m365', 'win11-24h2-avd', 'win11-23h2-avd-m365', 'win11-23h2-avd', 'win10-22h2-avd', 'ws2025-datacenter', 'ws2022-datacenter', 'custom-optimized', 'custom-unoptimized')]
    [string]$OsImage = 'win11-24h2-avd-m365',

    [Parameter()]
    [bool]$IntuneEnrolled = $true,

    [Parameter()]
    [string]$FederalAvdHandoffPath,

    [Parameter()]
    [switch]$EmitV2Bundle,

    [Parameter()]
    [ValidateSet('OfflineFixture', 'ExistingHostPool', 'SandboxBatch')]
    [string]$Mode = 'OfflineFixture',

    [Parameter()]
    [switch]$StartStoppedHosts,

    [Parameter()]
    [string]$SandboxBatchApproval,

    [Parameter()]
    [string]$BatchId,

    [Parameter()]
    [string]$RunRecordRef,

    [Parameter()]
    [string]$RawArtifactSha256,

    [Parameter()]
    [string]$BenchmarkCommit,

    [Parameter()]
    [string]$DiskSpdPath,

    [Parameter()]
    [string[]]$AllowedDiskSpdSha256,

    [Parameter()]
    [string]$StorageTestDirectory,

    [Parameter()]
    [string]$MeasuredDataPath,

    [Parameter()]
    [string]$WorkspaceId,

    [Parameter()]
    [string]$HostPoolName,

    [Parameter()]
    [ValidateRange(1, 168)]
    [int]$WindowHours = 2,

    [Parameter()]
    [string]$OutputPath,

    [Parameter()]
    [string]$EstateIndexRoot,

    [Parameter()]
    [switch]$PassThru
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$modulePath = Join-Path $PSScriptRoot 'scripts' 'AvdBenchmark.psm1'
Import-Module $modulePath -Force

$approval = Test-AvdSandboxApproval -Mode $Mode -StartStoppedHosts:$StartStoppedHosts -SandboxBatchApproval $SandboxBatchApproval
if (-not $approval.Approved) {
    throw $approval.Reason
}

if ([string]::IsNullOrWhiteSpace($OutputPath)) {
    $cloudDrive = Join-Path $HOME 'clouddrive'
    if (Test-Path -LiteralPath $cloudDrive -PathType Container) {
        $OutputPath = Join-Path $cloudDrive 'avd-benchmark-out'
    } else {
        $OutputPath = Join-Path $PSScriptRoot 'out'
    }
}

$invokeParams = @{
    ProfileId              = $ProfileId
    WorkloadClass          = $WorkloadClass
    VmSku                  = $VmSku
    OsDiskType             = $OsDiskType
    EncryptionAtHost       = $EncryptionAtHost
    WdotProfile            = $WdotProfile
    DefenderCachePresealed = $DefenderCachePresealed
    FslogixExclusions      = $FslogixExclusions
    ProfileStorageSku      = $ProfileStorageSku
    RecoveryTier           = $RecoveryTier
    Cloud                  = $Cloud
    JoinType               = $JoinType
    NetworkEgress          = $NetworkEgress
    SmbChannelEncryption   = $SmbChannelEncryption
    OsImage                = $OsImage
    IntuneEnrolled         = $IntuneEnrolled
    FederalAvdHandoffPath  = $FederalAvdHandoffPath
    Mode                   = $Mode
    StartStoppedHosts      = [bool]$StartStoppedHosts
    SandboxBatchApproval   = $SandboxBatchApproval
    BatchId                = $BatchId
    RunRecordRef           = $RunRecordRef
    RawArtifactSha256      = $RawArtifactSha256
    BenchmarkCommit        = $BenchmarkCommit
    DiskSpdPath            = $DiskSpdPath
    AllowedDiskSpdSha256   = $AllowedDiskSpdSha256
    StorageTestDirectory   = $StorageTestDirectory
    MeasuredDataPath       = $MeasuredDataPath
    WorkspaceId            = $WorkspaceId
    HostPoolName           = $HostPoolName
    WindowHours            = $WindowHours
}
if ($PSBoundParameters.ContainsKey('ProfileAuth')) {
    $invokeParams['ProfileAuth'] = $ProfileAuth
}
$result = Invoke-AvdBenchmarkProfile @invokeParams

if ($PSCmdlet.ShouldProcess($OutputPath, "Write C25 benchmark result $($result.id).json")) {
    if (-not (Test-Path -LiteralPath $OutputPath -PathType Container)) {
        New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
    }
    $outFile = Join-Path $OutputPath "$($result.id).json"
    $json = $result | ConvertTo-Json -Depth 12
    Set-Content -LiteralPath $outFile -Value $json -Encoding utf8NoBOM
    if ($EmitV2Bundle) {
        if ($Mode -ne 'OfflineFixture') {
            throw "Refusing to emit an offline fixture v2 bundle in Mode '$Mode'. -EmitV2Bundle currently supports OfflineFixture only."
        }
        $v2ModulePath = Join-Path $PSScriptRoot 'scripts' 'AvdBenchmarkV2.psm1'
        Import-Module $v2ModulePath -Force
        $handoffObj = if (-not [string]::IsNullOrWhiteSpace($FederalAvdHandoffPath)) { Get-Content -LiteralPath $FederalAvdHandoffPath -Raw } else { $null }
        $v2Bundle = New-AvdV2OfflineRunBundle -Cloud $Cloud -VmSku $result.environment.vmSku -Vcpu $result.environment.vcpu -MemoryGiB $result.environment.memoryGiB -OsDiskType $result.environment.osDiskType -Mode $(if ($Mode -eq 'ExistingHostPool') { 'ExternalAttach' } else { $Mode }) -FederalAvdHandoff $handoffObj
        $v2File = Join-Path $OutputPath "$($v2Bundle.runId).v2.json"
        Set-Content -LiteralPath $v2File -Value ($v2Bundle | ConvertTo-Json -Depth 12) -Encoding utf8NoBOM
    }
    if (-not [string]::IsNullOrWhiteSpace($EstateIndexRoot)) {
        $ragModulePath = Join-Path $PSScriptRoot 'scripts' 'AvdEstateRag.psm1'
        if (Test-Path -LiteralPath $ragModulePath) {
            Import-Module $ragModulePath -Force
            $ragNarrative = Get-AvdBenchmarkRagNarrative -IndexRoot $EstateIndexRoot -Operation 'check_index'
            $null = Write-AvdBenchmarkNarrativeSidecar -OutputPath $OutputPath -ResultId $result.id -Narrative $ragNarrative
        }
    }
    $statePayload = [ordered]@{
        v       = 1
        stage   = 'benchmark'
        status  = 'done'
        profile = $ProfileId
        id      = $result.id
        gate    = $result.verdict.experienceGate
        file    = (Split-Path -Leaf $outFile)
    } | ConvertTo-Json -Compress
    Write-Host "<<<AVDBM-STATE $statePayload AVDBM-STATE>>>"
}

if ($PassThru) {
    return $result
}
