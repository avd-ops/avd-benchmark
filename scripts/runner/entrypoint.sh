#!/usr/bin/env bash
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.
# Hardened DetachedAci entrypoint: tool/module preflight, pinned git verification, runtime approval/step SHA-256 checks,
# non-mutating negative tamper probes, t=0 heartbeat, zero bash->pwsh interpolation, and Layer 2 timeout wrapper.

set -euo pipefail

require_env() {
  local name="$1"
  if [ -z "${!name:-}" ]; then
    echo "Error: required environment variable ${name} is missing or empty." >&2
    exit 1
  fi
}

validate_rel_blob_path() {
  local name="$1"
  local val="$2"
  local blob_rx='^[A-Za-z0-9._/-]+$'
  if (( ${#val} < 1 || ${#val} > 256 )); then
    echo "Error: ${name} must be between 1 and 256 characters." >&2
    exit 1
  fi
  if [[ ! "${val}" =~ ${blob_rx} ]]; then
    echo "Error: ${name} must match relative blob path regex ^[A-Za-z0-9._/-]+$." >&2
    exit 1
  fi
  if [[ "${val}" == /* ]] || [[ "${val}" == *'..'* ]]; then
    echo "Error: ${name} rejects leading slash or parent traversal '..'." >&2
    exit 1
  fi
}

require_env "AVDBM_BATCH_ID"
require_env "AVDBM_GROUP_ID"
require_env "AVDBM_RUNNER_COMMIT"
require_env "AVDBM_REPO_URL"
require_env "AVDBM_T_KILL_EPOCH_UTC"
require_env "AVDBM_STORAGE_ACCOUNT"
require_env "AVDBM_APPROVALS_CONTAINER"
require_env "AVDBM_RECORDS_CONTAINER"
require_env "AVDBM_LOGS_CONTAINER"
require_env "AVDBM_APPROVAL_BLOB"
require_env "AVDBM_BATCH_BLOB"
require_env "AVDBM_CLOUD_PROFILE"

GUID_REGEX='^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'
SHA40_REGEX='^[0-9a-f]{40}$'
ORIGIN_REGEX='^https://([A-Za-z0-9.-]+)/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)(\.git)?$'
DIGEST_IMAGE_REGEX='^[a-z0-9._/-]+(:[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$'

if [[ ! "${AVDBM_BATCH_ID}" =~ ^b[0-9]{8}-[0-9]{4}(-[a-z0-9._-]{1,24})?$ ]]; then
  echo "Error: AVDBM_BATCH_ID format is invalid." >&2
  exit 1
fi

if [[ ! "${AVDBM_GROUP_ID}" =~ ^[a-z0-9][a-z0-9._-]{1,47}$ ]]; then
  echo "Error: AVDBM_GROUP_ID format is invalid." >&2
  exit 1
fi

if [[ ! "${AVDBM_RUNNER_COMMIT}" =~ ${SHA40_REGEX} ]]; then
  echo "Error: AVDBM_RUNNER_COMMIT must be a 40-character lowercase hex SHA." >&2
  exit 1
fi

if [[ ! "${AVDBM_T_KILL_EPOCH_UTC}" =~ ^[0-9]+$ ]]; then
  echo "Error: AVDBM_T_KILL_EPOCH_UTC must be an integer Unix epoch timestamp." >&2
  exit 1
fi

if [[ ! "${AVDBM_STORAGE_ACCOUNT}" =~ ^[a-z0-9]{3,24}$ ]]; then
  echo "Error: AVDBM_STORAGE_ACCOUNT format is invalid." >&2
  exit 1
fi

for cname in AVDBM_APPROVALS_CONTAINER AVDBM_RECORDS_CONTAINER AVDBM_LOGS_CONTAINER; do
  if [[ ! "${!cname}" =~ ^[a-z0-9-]{3,63}$ ]]; then
    echo "Error: ${cname} format is invalid." >&2
    exit 1
  fi
done

validate_rel_blob_path "AVDBM_APPROVAL_BLOB" "${AVDBM_APPROVAL_BLOB}"
validate_rel_blob_path "AVDBM_BATCH_BLOB" "${AVDBM_BATCH_BLOB}"

# Pre-flight binary and Az.* module checks
for req_bin in git pwsh; do
  if ! command -v "${req_bin}" >/dev/null 2>&1; then
    echo "Error: required binary '${req_bin}' not found on PATH." >&2
    exit 1
  fi
done

if [ "${AVDBM_OFFLINE_SELFTEST:-0}" != "1" ]; then
  if ! command -v az >/dev/null 2>&1; then
    echo "Error: required binary 'az' not found on PATH." >&2
    exit 1
  fi
  tmp_ps1="$(mktemp "${TMPDIR:-/tmp}/avdbm_pwsh.XXXXXX.ps1")"
  cat <<'PWSH_EOF' > "${tmp_ps1}"
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$requiredModules = @(
  'Az.Accounts',
  'Az.Resources',
  'Az.Storage',
  'Az.Compute',
  'Az.ContainerInstance',
  'Az.Automation',
  'Az.OperationalInsights',
  'Az.ResourceGraph'
)
$missing = @()
foreach ($m in $requiredModules) {
  if ($null -eq (Get-Module -ListAvailable -Name $m | Select-Object -First 1)) {
    $missing += $m
  }
}
if ($missing.Count -gt 0) {
  throw ("Missing required Az.* PowerShell module(s): " + ($missing -join ', '))
}
PWSH_EOF
  set +e
  pwsh -NoLogo -NoProfile -NonInteractive -File "${tmp_ps1}"
  pwsh_rc=$?
  set -e
  rm -f "${tmp_ps1}"
  if [ "${pwsh_rc}" -ne 0 ]; then
    exit "${pwsh_rc}"
  fi
fi

if [[ ! "${AVDBM_REPO_URL}" =~ ${ORIGIN_REGEX} ]]; then
  echo "Error: AVDBM_REPO_URL does not match allowed HTTPS origin pattern." >&2
  exit 1
fi
AVDBM_REPO_HOST="${BASH_REMATCH[1]}"
AVDBM_REPO_OWNER="${BASH_REMATCH[2]}"
if [ "${AVDBM_CLOUD_PROFILE}" = "commercial" ] || [ "${AVDBM_CLOUD_PROFILE}" = "usgov" ]; then
  if [ "${AVDBM_REPO_HOST}" != "github.com" ]; then
    echo "Error: AVDBM_REPO_URL host '${AVDBM_REPO_HOST}' must be github.com for ${AVDBM_CLOUD_PROFILE}." >&2
    exit 1
  fi
fi

# Validate 8 optional non-secret environment variables
if [ -n "${AVDBM_TENANT_ID:-}" ] && [[ ! "${AVDBM_TENANT_ID}" =~ ${GUID_REGEX} ]]; then
  echo "Error: AVDBM_TENANT_ID must be a valid GUID." >&2
  exit 1
fi

if [ -n "${AVDBM_APPROVED_SUBSCRIPTIONS:-}" ]; then
  if [[ "${AVDBM_APPROVED_SUBSCRIPTIONS}" == *, || "${AVDBM_APPROVED_SUBSCRIPTIONS}" == ,* || "${AVDBM_APPROVED_SUBSCRIPTIONS}" == *,,* ]]; then
    echo "Error: AVDBM_APPROVED_SUBSCRIPTIONS must not contain empty, leading, or trailing comma segments." >&2
    exit 1
  fi
  IFS=',' read -r -a _sub_arr <<< "${AVDBM_APPROVED_SUBSCRIPTIONS}"
  if [ "${#_sub_arr[@]}" -eq 0 ]; then
    echo "Error: AVDBM_APPROVED_SUBSCRIPTIONS must contain at least one GUID when set." >&2
    exit 1
  fi
  for _s in "${_sub_arr[@]}"; do
    if [[ ! "${_s}" =~ ${GUID_REGEX} ]]; then
      echo "Error: AVDBM_APPROVED_SUBSCRIPTIONS contains invalid GUID '${_s}'." >&2
      exit 1
    fi
  done
fi

if [ -n "${AVDBM_HANDOFF_BLOB:-}" ]; then
  validate_rel_blob_path "AVDBM_HANDOFF_BLOB" "${AVDBM_HANDOFF_BLOB}"
fi

if [ -n "${AVDBM_SUT_CONFIG_BLOB:-}" ]; then
  validate_rel_blob_path "AVDBM_SUT_CONFIG_BLOB" "${AVDBM_SUT_CONFIG_BLOB}"
fi

AVDOPS_REPO_HOST=""
AVDOPS_REPO_OWNER=""
if [ -n "${AVDBM_AVDOPS_REPO_URL:-}" ] || [ -n "${AVDBM_AVDOPS_COMMIT:-}" ]; then
  require_env "AVDBM_AVDOPS_REPO_URL"
  require_env "AVDBM_AVDOPS_COMMIT"
  if [[ ! "${AVDBM_AVDOPS_REPO_URL}" =~ ${ORIGIN_REGEX} ]]; then
    echo "Error: AVDBM_AVDOPS_REPO_URL does not match allowed HTTPS origin pattern." >&2
    exit 1
  fi
  AVDOPS_REPO_HOST="${BASH_REMATCH[1]}"
  AVDOPS_REPO_OWNER="${BASH_REMATCH[2]}"
  if [ "${AVDBM_CLOUD_PROFILE}" = "commercial" ] || [ "${AVDBM_CLOUD_PROFILE}" = "usgov" ]; then
    if [ "${AVDOPS_REPO_HOST}" != "github.com" ]; then
      echo "Error: AVDBM_AVDOPS_REPO_URL host '${AVDOPS_REPO_HOST}' must be github.com for ${AVDBM_CLOUD_PROFILE}." >&2
      exit 1
    fi
  fi
  if [[ ! "${AVDBM_AVDOPS_COMMIT}" =~ ${SHA40_REGEX} ]]; then
    echo "Error: AVDBM_AVDOPS_COMMIT must be a 40-character lowercase hex SHA." >&2
    exit 1
  fi
fi

FEDAVD_REPO_HOST=""
FEDAVD_REPO_OWNER=""
if [ -n "${AVDBM_FEDERALAVD_REPO_URL:-}" ] || [ -n "${AVDBM_FEDERALAVD_COMMIT:-}" ]; then
  require_env "AVDBM_FEDERALAVD_REPO_URL"
  require_env "AVDBM_FEDERALAVD_COMMIT"
  if [[ ! "${AVDBM_FEDERALAVD_REPO_URL}" =~ ${ORIGIN_REGEX} ]]; then
    echo "Error: AVDBM_FEDERALAVD_REPO_URL does not match allowed HTTPS origin pattern." >&2
    exit 1
  fi
  FEDAVD_REPO_HOST="${BASH_REMATCH[1]}"
  FEDAVD_REPO_OWNER="${BASH_REMATCH[2]}"
  if [ "${AVDBM_CLOUD_PROFILE}" = "commercial" ] || [ "${AVDBM_CLOUD_PROFILE}" = "usgov" ]; then
    if [ "${FEDAVD_REPO_HOST}" != "github.com" ]; then
      echo "Error: AVDBM_FEDERALAVD_REPO_URL host '${FEDAVD_REPO_HOST}' must be github.com for ${AVDBM_CLOUD_PROFILE}." >&2
      exit 1
    fi
  fi
  if [[ ! "${AVDBM_FEDERALAVD_COMMIT}" =~ ${SHA40_REGEX} ]]; then
    echo "Error: AVDBM_FEDERALAVD_COMMIT must be a 40-character lowercase hex SHA." >&2
    exit 1
  fi
fi

if [ -n "${AVDBM_CONTAINER_IMAGE_DIGEST:-}" ] && [[ ! "${AVDBM_CONTAINER_IMAGE_DIGEST}" =~ ${DIGEST_IMAGE_REGEX} ]]; then
  echo "Error: AVDBM_CONTAINER_IMAGE_DIGEST must be digest-pinned (@sha256:<64-hex>)." >&2
  exit 1
fi

export GIT_CONFIG_NOSYSTEM=1
export GIT_CONFIG_GLOBAL=/dev/null
export GIT_TERMINAL_PROMPT=0

GIT_HARDENED_ARGS=(
  -c core.hooksPath=/dev/null
  -c core.symlinks=false
  -c submodule.recurse=false
  -c fetch.recurseSubmodules=false
  -c protocol.allow=never
  -c protocol.https.allow=always
  -c http.sslVerify=true
)

clone_and_verify_repo() {
  local repo_url="$1"
  local expected_host="$2"
  local expected_owner="$3"
  local expected_commit="$4"
  local dest_dir="$5"

  if [ ! -d "${dest_dir}/.git" ]; then
    git "${GIT_HARDENED_ARGS[@]}" clone --no-checkout --filter=blob:none "${repo_url}" "${dest_dir}"
  fi

  local actual_origin
  actual_origin="$(git -C "${dest_dir}" "${GIT_HARDENED_ARGS[@]}" remote get-url origin)"
  if [[ ! "${actual_origin}" =~ ${ORIGIN_REGEX} ]]; then
    echo "Error: git origin URL '${actual_origin}' failed allowlist regex check." >&2
    exit 1
  fi
  local actual_host="${BASH_REMATCH[1]}"
  local actual_owner="${BASH_REMATCH[2]}"
  if [ "${actual_host}" != "${expected_host}" ] || [ "${actual_owner}" != "${expected_owner}" ]; then
    echo "Error: git origin (${actual_origin}) does not match configured URL (${repo_url})." >&2
    exit 1
  fi

  git -C "${dest_dir}" "${GIT_HARDENED_ARGS[@]}" fetch --depth=1 origin "${expected_commit}"
  git -C "${dest_dir}" "${GIT_HARDENED_ARGS[@]}" checkout --force "${expected_commit}"

  local head_sha
  head_sha="$(git -C "${dest_dir}" "${GIT_HARDENED_ARGS[@]}" rev-parse --verify HEAD)"
  if [ "${head_sha}" != "${expected_commit}" ]; then
    echo "Error: checked-out HEAD (${head_sha}) != expected commit (${expected_commit}) in ${dest_dir}." >&2
    exit 1
  fi

  git -C "${dest_dir}" "${GIT_HARDENED_ARGS[@]}" fsck --strict --no-dangling
}

RUN_ROOT="${AVDBM_RUN_ROOT:-/tmp/avdbm-run}"
WORK_DIR="${AVDBM_WORK_DIR:-${RUN_ROOT}/repo}"
AVDOPS_DIR="${AVDBM_AVDOPS_DIR:-${RUN_ROOT}/avd-ops}"
FEDERALAVD_DIR="${AVDBM_FEDERALAVD_DIR:-${RUN_ROOT}/federalavd}"
STATE_DIR="${RUN_ROOT}/state"
RUN_OUTPUT_DIR="${RUN_ROOT}/out"
REDACTED_DIR="${RUN_ROOT}/redacted"
LOG_CHUNK_DIR="${RUN_ROOT}/log-chunks"
mkdir -p "${RUN_ROOT}" "${STATE_DIR}" "${RUN_OUTPUT_DIR}" "${REDACTED_DIR}" "${LOG_CHUNK_DIR}"

clone_and_verify_repo "${AVDBM_REPO_URL}" "${AVDBM_REPO_HOST}" "${AVDBM_REPO_OWNER}" "${AVDBM_RUNNER_COMMIT}" "${WORK_DIR}"

if [ -n "${AVDBM_AVDOPS_REPO_URL:-}" ]; then
  clone_and_verify_repo "${AVDBM_AVDOPS_REPO_URL}" "${AVDOPS_REPO_HOST}" "${AVDOPS_REPO_OWNER}" "${AVDBM_AVDOPS_COMMIT}" "${AVDOPS_DIR}"
fi

if [ -n "${AVDBM_FEDERALAVD_REPO_URL:-}" ]; then
  clone_and_verify_repo "${AVDBM_FEDERALAVD_REPO_URL}" "${FEDAVD_REPO_HOST}" "${FEDAVD_REPO_OWNER}" "${AVDBM_FEDERALAVD_COMMIT}" "${FEDERALAVD_DIR}"
fi

case "${AVDBM_CLOUD_PROFILE}" in
  commercial) AZ_CLOUD="AzureCloud" ;;
  usgov)      AZ_CLOUD="AzureUSGovernment" ;;
  ussec)      AZ_CLOUD="USSEC" ;;
  usnat)      AZ_CLOUD="USNat" ;;
  *)
    echo "Error: unsupported AVDBM_CLOUD_PROFILE '${AVDBM_CLOUD_PROFILE}'." >&2
    exit 1
    ;;
esac

if [ "${AVDBM_SKIP_AZ_LOGIN:-0}" != "1" ]; then
  az cloud set --name "${AZ_CLOUD}" >/dev/null
  az login --identity --allow-no-subscriptions >/dev/null
fi

APPROVAL_LOCAL_PATH="${STATE_DIR}/approval.json"
BATCH_LOCAL_PATH="${STATE_DIR}/batch.json"
HANDOFF_LOCAL_PATH="${STATE_DIR}/handoff.json"
SUT_CONFIG_LOCAL_PATH="${STATE_DIR}/sut-config.json"
MANIFEST_LOCAL_PATH="${RUN_OUTPUT_DIR}/runner-${AVDBM_GROUP_ID}.manifest.json"
HEARTBEAT_LOCAL_PATH="${STATE_DIR}/heartbeat.json"
RAW_LOG_PATH="${STATE_DIR}/runner-raw.log"
FINAL_LOG_CHUNK="${LOG_CHUNK_DIR}/chunk-final.log"

if [ "${AVDBM_OFFLINE_SELFTEST:-0}" != "1" ]; then
  az storage blob download \
    --account-name "${AVDBM_STORAGE_ACCOUNT}" \
    --container-name "${AVDBM_APPROVALS_CONTAINER}" \
    --name "${AVDBM_APPROVAL_BLOB}" \
    --file "${APPROVAL_LOCAL_PATH}" \
    --auth-mode login \
    --no-progress >/dev/null

  az storage blob download \
    --account-name "${AVDBM_STORAGE_ACCOUNT}" \
    --container-name "${AVDBM_APPROVALS_CONTAINER}" \
    --name "${AVDBM_BATCH_BLOB}" \
    --file "${BATCH_LOCAL_PATH}" \
    --auth-mode login \
    --no-progress >/dev/null

  if [ -n "${AVDBM_HANDOFF_BLOB:-}" ]; then
    az storage blob download \
      --account-name "${AVDBM_STORAGE_ACCOUNT}" \
      --container-name "${AVDBM_APPROVALS_CONTAINER}" \
      --name "${AVDBM_HANDOFF_BLOB}" \
      --file "${HANDOFF_LOCAL_PATH}" \
      --auth-mode login \
      --no-progress >/dev/null
  fi

  if [ -n "${AVDBM_SUT_CONFIG_BLOB:-}" ]; then
    az storage blob download \
      --account-name "${AVDBM_STORAGE_ACCOUNT}" \
      --container-name "${AVDBM_APPROVALS_CONTAINER}" \
      --name "${AVDBM_SUT_CONFIG_BLOB}" \
      --file "${SUT_CONFIG_LOCAL_PATH}" \
      --auth-mode login \
      --no-progress >/dev/null
  fi
fi

export WORK_DIR STATE_DIR RUN_OUTPUT_DIR REDACTED_DIR LOG_CHUNK_DIR
export BATCH_LOCAL_PATH APPROVAL_LOCAL_PATH HANDOFF_LOCAL_PATH SUT_CONFIG_LOCAL_PATH
export MANIFEST_LOCAL_PATH HEARTBEAT_LOCAL_PATH RAW_LOG_PATH FINAL_LOG_CHUNK
export AVDBM_REPO_HOST AVDBM_REPO_OWNER AVDOPS_REPO_HOST AVDOPS_REPO_OWNER FEDAVD_REPO_HOST FEDAVD_REPO_OWNER

# Runtime verification of approval.json, batch digests, airGapProfile mirrors, image digest, optional blobs/commits, and steps[] SHA-256
tmp_ps1="$(mktemp "${TMPDIR:-/tmp}/avdbm_pwsh.XXXXXX.ps1")"
cat <<'PWSH_EOF' > "${tmp_ps1}"
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$workDir = $env:WORK_DIR
Import-Module (Join-Path $workDir 'scripts/runner/AvdBenchmarkRunner.psm1') -Force

$batchSchema = Read-RunnerJsonSafe -Path (Join-Path $workDir 'contracts/benchmark-batch.schema.json')
$approvalSchema = Read-RunnerJsonSafe -Path (Join-Path $workDir 'contracts/approval.schema.json')
$batch = Read-RunnerJsonSafe -Path $env:BATCH_LOCAL_PATH
[void](Test-RunnerJsonSchema -Data $batch -Schema $batchSchema -RootSchema $batchSchema -ThrowOnError)

$approval = Read-RunnerJsonSafe -Path $env:APPROVAL_LOCAL_PATH
[void](Test-RunnerJsonSchema -Data $approval -Schema $approvalSchema -RootSchema $approvalSchema -ThrowOnError)
[void](Test-RunnerApprovalRecord -Approval $approval -BatchConfig $batch)

$cloudProf = [string]$batch['cloudProfile']
if ($cloudProf -ne $env:AVDBM_CLOUD_PROFILE) {
  throw "Batch cloudProfile '$cloudProf' does not match AVDBM_CLOUD_PROFILE '$($env:AVDBM_CLOUD_PROFILE)'."
}

# Container image digest pinning check
$imgDigest = [string]$batch['containerImageDigest']
if ($imgDigest -notmatch '^[a-z0-9._/-]+(?::[A-Za-z0-9._-]+)?@sha256:[0-9a-f]{64}$') {
  throw "Batch containerImageDigest is not digest-pinned: '$imgDigest'."
}
if (-not [string]::IsNullOrWhiteSpace($env:AVDBM_CONTAINER_IMAGE_DIGEST) -and ($imgDigest -cne $env:AVDBM_CONTAINER_IMAGE_DIGEST)) {
  throw "AVDBM_CONTAINER_IMAGE_DIGEST does not match batch containerImageDigest."
}

$airGapMirrors = @()
if ($cloudProf -in @('ussec', 'usnat')) {
  if (-not $batch.Contains('airGapProfile') -or $null -eq $batch['airGapProfile']) {
    throw "Air-gapped profile '$cloudProf' requires batch.airGapProfile."
  }
  $ag = $batch['airGapProfile']
  [void](Get-RunnerCloudProfile -CloudProfile $cloudProf -AirGapProfile $ag -RepoRoot $workDir)
  $mcrMirror = [string]$ag['mcrMirror']
  if (-not $imgDigest.StartsWith(($mcrMirror.TrimEnd('/') + '/'), [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "Container image digest '$imgDigest' is outside airGapProfile.mcrMirror '$mcrMirror'."
  }
  $mcrHost = ($mcrMirror -split '/')[0] -split ':' | Select-Object -First 1
  if (-not [string]::IsNullOrWhiteSpace($mcrHost)) {
    $airGapMirrors += $mcrHost
  }
  if (-not [string]::IsNullOrWhiteSpace($env:AVDBM_AIRGAP_GIT_MIRROR_HOST)) {
    $airGapMirrors += $env:AVDBM_AIRGAP_GIT_MIRROR_HOST
  }
  if ($airGapMirrors.Count -gt 0) {
    $allowedHosts = @($airGapMirrors) + @('github.com')
    if (-not ($allowedHosts -contains $env:AVDBM_REPO_HOST)) {
      throw "AVDBM_REPO_URL host '$($env:AVDBM_REPO_HOST)' is not an approved airGapProfile mirror."
    }
    if (-not [string]::IsNullOrWhiteSpace($env:AVDOPS_REPO_HOST) -and -not ($allowedHosts -contains $env:AVDOPS_REPO_HOST)) {
      throw "AVDBM_AVDOPS_REPO_URL host '$($env:AVDOPS_REPO_HOST)' is not an approved airGapProfile mirror."
    }
    if (-not [string]::IsNullOrWhiteSpace($env:FEDAVD_REPO_HOST) -and -not ($allowedHosts -contains $env:FEDAVD_REPO_HOST)) {
      throw "AVDBM_FEDERALAVD_REPO_URL host '$($env:FEDAVD_REPO_HOST)' is not an approved airGapProfile mirror."
    }
  }
}

$allowedOwners = @(if ($batch.Contains('allowedRepoOwners') -and $null -ne $batch['allowedRepoOwners']) { $batch['allowedRepoOwners'] })
if (@($allowedOwners).Count -eq 0 -or -not (@($allowedOwners) -contains $env:AVDBM_REPO_OWNER)) {
  throw "Git origin owner '$($env:AVDBM_REPO_OWNER)' is not in batch allowedRepoOwners."
}
if (-not [string]::IsNullOrWhiteSpace($env:AVDOPS_REPO_OWNER) -and -not (@($allowedOwners) -contains $env:AVDOPS_REPO_OWNER)) {
  throw "avd-ops origin owner '$($env:AVDOPS_REPO_OWNER)' is not in batch allowedRepoOwners."
}
if (-not [string]::IsNullOrWhiteSpace($env:FEDAVD_REPO_OWNER) -and -not (@($allowedOwners) -contains $env:FEDAVD_REPO_OWNER)) {
  throw "FederalAVD origin owner '$($env:FEDAVD_REPO_OWNER)' is not in batch allowedRepoOwners."
}
foreach ($bg in @($batch['groups'])) {
  $sRepo = [string]$bg['codeHashes']['sourceRepo']
  $sOwner = ($sRepo -split '/')[0]
  if (-not (@($allowedOwners) -contains $sOwner)) {
    throw "Group sourceRepo '$sRepo' owner is not in batch allowedRepoOwners."
  }
}

$group = @($batch['groups'] | Where-Object { $_['groupId'] -eq $env:AVDBM_GROUP_ID }) | Select-Object -First 1
if ($null -eq $group) {
  throw "Group '$($env:AVDBM_GROUP_ID)' not found in batch."
}

$epSha = Get-RunnerSha256Hex -Path (Join-Path $workDir 'scripts/runner/entrypoint.sh')
if ($epSha -ne [string]$group['codeHashes']['entrypointSha256']) {
  throw 'entrypoint.sh SHA-256 mismatch against pinned group codeHashes.entrypointSha256.'
}
$runnerSha = Get-RunnerSha256Hex -Path (Join-Path $workDir 'scripts/runner/Invoke-AvdBenchmarkBatch.ps1')
if ($runnerSha -ne [string]$group['codeHashes']['runnerScriptSha256']) {
  throw 'Invoke-AvdBenchmarkBatch.ps1 SHA-256 mismatch against pinned group codeHashes.runnerScriptSha256.'
}

$rootPrefix = [System.IO.Path]::GetFullPath($workDir).TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
foreach ($st in @($group['steps'])) {
  $rel = [string]$st['scriptPath']
  $full = [System.IO.Path]::GetFullPath((Join-Path $workDir $rel))
  if (-not $full.StartsWith($rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "Step scriptPath escapes repo root: $rel"
  }
  $actualSha = Get-RunnerSha256Hex -Path $full
  if ($actualSha -ne [string]$st['sha256']) {
    throw "Step SHA-256 mismatch for $rel"
  }
}

$handoffMeta = $null
if (-not [string]::IsNullOrWhiteSpace($env:AVDBM_HANDOFF_BLOB)) {
  if (-not (Test-Path -LiteralPath $env:HANDOFF_LOCAL_PATH -PathType Leaf)) {
    throw 'AVDBM_HANDOFF_BLOB was configured but handoff.json is missing.'
  }
  $handoffSha = Get-RunnerSha256Hex -Path $env:HANDOFF_LOCAL_PATH
  if ($batch.Contains('handoffRef') -and $null -ne $batch['handoffRef']) {
    $expHandoffSha = [string]$batch['handoffRef']['sha256']
    if ($handoffSha -cne $expHandoffSha) {
      throw "Handoff SHA-256 ($handoffSha) does not match batch.handoffRef.sha256 ($expHandoffSha)."
    }
  }
  $rawHandoff = Read-RunnerJsonSafe -Path $env:HANDOFF_LOCAL_PATH
  $handoffMeta = Resolve-RunnerHandoffMetadata -Handoff $rawHandoff -ContractRoot $workDir
}

$sutCfg = $null
if (-not [string]::IsNullOrWhiteSpace($env:AVDBM_SUT_CONFIG_BLOB)) {
  if (-not $batch.Contains('lifecycleChain') -or $null -eq $batch['lifecycleChain']) {
    throw 'AVDBM_SUT_CONFIG_BLOB requires batch.lifecycleChain.'
  }
  if (-not (Test-Path -LiteralPath $env:SUT_CONFIG_LOCAL_PATH -PathType Leaf)) {
    throw 'AVDBM_SUT_CONFIG_BLOB was configured but sut-config.json is missing.'
  }
  $cfgSha = Get-RunnerSha256Hex -Path $env:SUT_CONFIG_LOCAL_PATH
  $expCfgSha = [string]$batch['lifecycleChain']['deployConfigDigest']
  if ($cfgSha -cne $expCfgSha) {
    throw "SUT config SHA-256 ($cfgSha) does not match lifecycleChain.deployConfigDigest ($expCfgSha)."
  }
  $sutCfg = Read-RunnerJsonSafe -Path $env:SUT_CONFIG_LOCAL_PATH
  if ([string]$sutCfg['schema'] -cne 'deploy-config/v2') {
    throw "SUT config schema must be 'deploy-config/v2'."
  }
  if (-not ($sutCfg['isLab'] -is [bool] -and $sutCfg['isLab'])) {
    throw 'SUT config must declare isLab: true.'
  }
  if ([string]$sutCfg['keyManagementDisks'] -ieq 'CustomerManagedHSM' -or [string]$sutCfg['fslogixKeyManagementStorage'] -ieq 'CustomerManagedHSM') {
    throw 'SUT config rejects CustomerManagedHSM.'
  }
}

if (-not [string]::IsNullOrWhiteSpace($env:AVDBM_AVDOPS_COMMIT)) {
  if (-not $batch.Contains('lifecycleChain') -or $null -eq $batch['lifecycleChain']) {
    throw 'AVDBM_AVDOPS_COMMIT requires batch.lifecycleChain.'
  }
  $expOpsCommit = [string]$batch['lifecycleChain']['avdOpsCommit']
  if ($env:AVDBM_AVDOPS_COMMIT -cne $expOpsCommit) {
    throw "AVDBM_AVDOPS_COMMIT ($($env:AVDBM_AVDOPS_COMMIT)) does not match lifecycleChain.avdOpsCommit ($expOpsCommit)."
  }
}

if (-not [string]::IsNullOrWhiteSpace($env:AVDBM_FEDERALAVD_COMMIT)) {
  $expectedFedRef = $null
  if ($null -ne $sutCfg -and $sutCfg.Contains('federalAvdRef')) {
    $expectedFedRef = [string]$sutCfg['federalAvdRef']
  }
  elseif ($null -ne $handoffMeta -and -not [string]::IsNullOrWhiteSpace([string]$handoffMeta['federalAvdRef'])) {
    $expectedFedRef = [string]$handoffMeta['federalAvdRef']
  }
  if ([string]::IsNullOrWhiteSpace($expectedFedRef)) {
    throw 'AVDBM_FEDERALAVD_COMMIT requires federalAvdRef binding from sut-config.json or federalavd-handoff/v1.'
  }
  if ($env:AVDBM_FEDERALAVD_COMMIT -cne $expectedFedRef) {
    throw "AVDBM_FEDERALAVD_COMMIT ($($env:AVDBM_FEDERALAVD_COMMIT)) does not match federalAvdRef ($expectedFedRef)."
  }
}
PWSH_EOF
set +e
pwsh -NoLogo -NoProfile -NonInteractive -File "${tmp_ps1}"
pwsh_rc=$?
set -e
rm -f "${tmp_ps1}"
if [ "${pwsh_rc}" -ne 0 ]; then
  exit "${pwsh_rc}"
fi

# Non-mutating negative tamper probes before claiming work
run_negative_tamper_probes() {
  local probe_file="${STATE_DIR}/tamper-probe.txt"
  printf 'probe\n' > "${probe_file}"

  # 1. approvals/ write must be denied
  if az storage blob upload \
      --account-name "${AVDBM_STORAGE_ACCOUNT}" \
      --container-name "${AVDBM_APPROVALS_CONTAINER}" \
      --name ".tamper-probe-${AVDBM_BATCH_ID}-${AVDBM_GROUP_ID}.txt" \
      --file "${probe_file}" \
      --auth-mode login \
      --no-progress >/dev/null 2>&1; then
    echo "Error: negative probe failed - runner was permitted to write to ${AVDBM_APPROVALS_CONTAINER}." >&2
    exit 1
  fi

  # 2. records-attended/ read & write must be denied
  if az storage blob list \
      --account-name "${AVDBM_STORAGE_ACCOUNT}" \
      --container-name "records-attended" \
      --auth-mode login >/dev/null 2>&1; then
    echo "Error: negative probe failed - runner was permitted to read records-attended." >&2
    exit 1
  fi
  if az storage blob upload \
      --account-name "${AVDBM_STORAGE_ACCOUNT}" \
      --container-name "records-attended" \
      --name ".tamper-probe-${AVDBM_BATCH_ID}.txt" \
      --file "${probe_file}" \
      --auth-mode login \
      --no-progress >/dev/null 2>&1; then
    echo "Error: negative probe failed - runner was permitted to write to records-attended." >&2
    exit 1
  fi

  # 3. records-detached/ blobs/delete must be denied
  if az storage blob delete \
      --account-name "${AVDBM_STORAGE_ACCOUNT}" \
      --container-name "${AVDBM_RECORDS_CONTAINER}" \
      --name ".nonexistent-delete-probe-${AVDBM_BATCH_ID}" \
      --auth-mode login >/dev/null 2>&1; then
    echo "Error: negative probe failed - runner blobs/delete was not denied on ${AVDBM_RECORDS_CONTAINER}." >&2
    exit 1
  fi

  # 4. Non-mutating Microsoft.Authorization/permissions check on rg-avdbm-guard
  if [ -n "${AVDBM_GUARD_SUBSCRIPTION_ID:-}" ]; then
    local perms_file="${STATE_DIR}/guard-perms.json"
    az rest \
      --method get \
      --uri "/subscriptions/${AVDBM_GUARD_SUBSCRIPTION_ID}/resourceGroups/rg-avdbm-guard/providers/Microsoft.Authorization/permissions?api-version=2022-04-01" \
      > "${perms_file}"
    local tmp_ps1
    tmp_ps1="$(mktemp "${TMPDIR:-/tmp}/avdbm_pwsh.XXXXXX.ps1")"
    cat <<'PWSH_EOF' > "${tmp_ps1}"
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $env:WORK_DIR 'scripts/runner/AvdBenchmarkRunner.psm1') -Force
$p = Read-RunnerJsonSafe -Path $env:PERMS_FILE
foreach ($entry in @($p['value'])) {
  foreach ($act in @($entry['actions'])) {
    if ($act -eq '*' -or $act -match 'Microsoft\.Authorization/roleAssignments/write' -or $act -match 'Microsoft\.Automation/') {
      throw "Disallowed guard permission detected: $act"
    }
  }
}
PWSH_EOF
    set +e
    PERMS_FILE="${perms_file}" pwsh -NoLogo -NoProfile -NonInteractive -File "${tmp_ps1}"
    local pwsh_rc=$?
    set -e
    rm -f "${tmp_ps1}"
    if [ "${pwsh_rc}" -ne 0 ]; then
      exit "${pwsh_rc}"
    fi
  fi
}

upload_heartbeat() {
  local hb_state="$1"
  local ts_utc
  ts_utc="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  local tmp_ps1
  tmp_ps1="$(mktemp "${TMPDIR:-/tmp}/avdbm_pwsh.XXXXXX.ps1")"
  cat <<'PWSH_EOF' > "${tmp_ps1}"
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $env:WORK_DIR 'scripts/runner/AvdBenchmarkRunner.psm1') -Force
$hb = [ordered]@{
  schema       = 'avd-detached-heartbeat/v1'
  batchId      = $env:AVDBM_BATCH_ID
  groupId      = $env:AVDBM_GROUP_ID
  runnerCommit = $env:AVDBM_RUNNER_COMMIT
  timestampUtc = $env:HB_TIMESTAMP_UTC
  state        = $env:HB_STATE
}
$txt = Protect-RunnerRedactedText -Text (ConvertTo-RunnerCanonicalJson -InputObject $hb)
$bytes = [System.Text.UTF8Encoding]::new($false).GetBytes($txt + "`n")
[void](Test-RunnerRedactedBytes -Bytes $bytes -ContextLabel 'heartbeat')
[System.IO.File]::WriteAllBytes($env:HEARTBEAT_LOCAL_PATH, $bytes)
PWSH_EOF
  set +e
  HB_STATE="${hb_state}" HB_TIMESTAMP_UTC="${ts_utc}" pwsh -NoLogo -NoProfile -NonInteractive -File "${tmp_ps1}"
  local pwsh_rc=$?
  set -e
  rm -f "${tmp_ps1}"
  if [ "${pwsh_rc}" -ne 0 ]; then
    exit "${pwsh_rc}"
  fi
  if [ "${AVDBM_OFFLINE_SELFTEST:-0}" != "1" ]; then
    az storage blob upload \
      --account-name "${AVDBM_STORAGE_ACCOUNT}" \
      --container-name "${AVDBM_LOGS_CONTAINER}" \
      --name "${AVDBM_BATCH_ID}/${AVDBM_GROUP_ID}/heartbeat.json" \
      --file "${HEARTBEAT_LOCAL_PATH}" \
      --overwrite true \
      --auth-mode login \
      --no-progress >/dev/null
  fi
}

if [ "${AVDBM_OFFLINE_SELFTEST:-0}" != "1" ]; then
  run_negative_tamper_probes
fi

# Emit t=0 scrubbed heartbeat before starting work
upload_heartbeat "started"

# Compute remaining Layer 2 timeout relative to launcher epoch
NOW_EPOCH_UTC="$(date -u +%s)"
T_KILL_SECONDS=$(( AVDBM_T_KILL_EPOCH_UTC - NOW_EPOCH_UTC ))
if [ "${T_KILL_SECONDS}" -le 0 ]; then
  echo "Error: AVDBM_T_KILL_EPOCH_UTC (${AVDBM_T_KILL_EPOCH_UTC}) already expired (now=${NOW_EPOCH_UTC})." >&2
  exit 1
fi

RUNNER_ARGS=(
  -BatchFile "${BATCH_LOCAL_PATH}"
  -ApprovalFile "${APPROVAL_LOCAL_PATH}"
  -GroupId "${AVDBM_GROUP_ID}"
  -RequireUnattended
  -OutputPath "${RUN_OUTPUT_DIR}"
  -ManifestOutputPath "${MANIFEST_LOCAL_PATH}"
  -RedactedArtifactDir "${REDACTED_DIR}"
  -LogChunkDirectory "${LOG_CHUNK_DIR}"
)

if [ "${AVDBM_OFFLINE_SELFTEST:-0}" != "1" ]; then
  RUNNER_ARGS+=(-UseLiveAzureHandlers)
fi
if [ -n "${AVDBM_HANDOFF_BLOB:-}" ] && [ -f "${HANDOFF_LOCAL_PATH}" ]; then
  RUNNER_ARGS+=(-HandoffFile "${HANDOFF_LOCAL_PATH}")
fi
if [ -n "${AVDBM_SUT_CONFIG_BLOB:-}" ] && [ -f "${SUT_CONFIG_LOCAL_PATH}" ]; then
  RUNNER_ARGS+=(-SutConfigPath "${SUT_CONFIG_LOCAL_PATH}")
fi
if [ -n "${AVDBM_AVDOPS_REPO_URL:-}" ] && [ -f "${AVDOPS_DIR}/scripts/deploy/Invoke-FederalAvdDeploy.ps1" ]; then
  RUNNER_ARGS+=(-FederalAvdDeployScript "${AVDOPS_DIR}/scripts/deploy/Invoke-FederalAvdDeploy.ps1")
fi
if [ -n "${AVDBM_FEDERALAVD_REPO_URL:-}" ] && [ -d "${FEDERALAVD_DIR}" ]; then
  RUNNER_ARGS+=(-FederalAvdPath "${FEDERALAVD_DIR}")
fi
if [ -n "${AVDBM_TENANT_ID:-}" ]; then
  RUNNER_ARGS+=(-TenantId "${AVDBM_TENANT_ID}")
fi
if [ -n "${AVDBM_APPROVED_SUBSCRIPTIONS:-}" ]; then
  RUNNER_ARGS+=(-ApprovedSubscriptions "${AVDBM_APPROVED_SUBSCRIPTIONS}")
fi

set +e
timeout --signal=TERM --kill-after=5m "${T_KILL_SECONDS}s" \
  pwsh -NoLogo -NoProfile -NonInteractive -File "${WORK_DIR}/scripts/runner/Invoke-AvdBenchmarkBatch.ps1" \
    "${RUNNER_ARGS[@]}" \
    > "${RAW_LOG_PATH}" 2>&1
rc=$?
set -e

# Scrub final raw log chunk and flush manifest accurately (preserving digests on timeout kill)
tmp_ps1="$(mktemp "${TMPDIR:-/tmp}/avdbm_pwsh.XXXXXX.ps1")"
cat <<'PWSH_EOF' > "${tmp_ps1}"
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $env:WORK_DIR 'scripts/runner/AvdBenchmarkRunner.psm1') -Force

$raw = if (Test-Path -LiteralPath $env:RAW_LOG_PATH) { [System.IO.File]::ReadAllText($env:RAW_LOG_PATH) } else { '' }
$redacted = Protect-RunnerRedactedText -Text $raw
$bytes = [System.Text.UTF8Encoding]::new($false).GetBytes($redacted)
[void](Test-RunnerRedactedBytes -Bytes $bytes -ContextLabel 'entrypoint-final-log')
[System.IO.File]::WriteAllBytes($env:FINAL_LOG_CHUNK, $bytes)

$rcInt = [int]$env:RUNNER_RC
$isTimeoutKill = ($rcInt -eq 124 -or $rcInt -eq 137 -or $rcInt -eq 143)
$chunksList = [System.Collections.Generic.List[object]]::new()
foreach ($f in @(Get-ChildItem -LiteralPath $env:LOG_CHUNK_DIR -File | Sort-Object Name)) {
  $fb = [System.IO.File]::ReadAllBytes($f.FullName)
  [void](Test-RunnerRedactedBytes -Bytes $fb -ContextLabel $f.Name)
  $chunksList.Add([ordered]@{ name = $f.Name; sha256 = (Get-RunnerSha256Hex -Bytes $fb) })
}
$chunks = $chunksList.ToArray()

$existingManifest = $null
if (Test-Path -LiteralPath $env:MANIFEST_LOCAL_PATH -PathType Leaf) {
  try {
    $existingManifest = Read-RunnerJsonSafe -Path $env:MANIFEST_LOCAL_PATH
  }
  catch {
    $existingManifest = $null
  }
}

if ($isTimeoutKill -or $null -eq $existingManifest) {
  $outcomeVal = if ($isTimeoutKill) { 'deadline-terminated' } else { 'failed' }
  $preservedRedactedSha = $null
  $preservedKqlSha = $null
  $preservedInvOutcome = 'unknown'
  if ($null -ne $existingManifest) {
    if ($existingManifest.Contains('redactedArtifactSha256') -and ([string]$existingManifest['redactedArtifactSha256']) -match '^[0-9a-f]{64}$') {
      $preservedRedactedSha = [string]$existingManifest['redactedArtifactSha256']
    }
    if ($existingManifest.Contains('kqlRedactedSha256') -and ([string]$existingManifest['kqlRedactedSha256']) -match '^[0-9a-f]{64}$') {
      $preservedKqlSha = [string]$existingManifest['kqlRedactedSha256']
    }
    if ($existingManifest.Contains('inventoryOutcome') -and ([string]$existingManifest['inventoryOutcome']) -in @('clean', 'leftovers', 'unknown')) {
      $preservedInvOutcome = [string]$existingManifest['inventoryOutcome']
    }
  }
  $m = [ordered]@{
    schema                 = 'avd-detached-manifest/v1'
    batchId                = $env:AVDBM_BATCH_ID
    groupId                = $env:AVDBM_GROUP_ID
    executionMode          = 'detached-aci'
    outcome                = $outcomeVal
    exitCode               = $rcInt
    completedAtUtc         = [DateTimeOffset]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
    redactedArtifactSha256 = $preservedRedactedSha
    kqlRedactedSha256      = $preservedKqlSha
    inventoryOutcome       = $preservedInvOutcome
    logChunks              = $chunks
  }
  $txt = ConvertTo-RunnerCanonicalJson -InputObject $m
  [System.IO.File]::WriteAllText($env:MANIFEST_LOCAL_PATH, $txt + "`n", [System.Text.UTF8Encoding]::new($false))
}
elseif ($rcInt -ne 0) {
  if ([string]$existingManifest['outcome'] -eq 'passed') {
    $existingManifest['outcome'] = 'failed'
  }
  $existingManifest['logChunks'] = $chunks
  $txt = ConvertTo-RunnerCanonicalJson -InputObject $existingManifest
  [System.IO.File]::WriteAllText($env:MANIFEST_LOCAL_PATH, $txt + "`n", [System.Text.UTF8Encoding]::new($false))
}
else {
  $existingManifest['logChunks'] = $chunks
  $txt = ConvertTo-RunnerCanonicalJson -InputObject $existingManifest
  [System.IO.File]::WriteAllText($env:MANIFEST_LOCAL_PATH, $txt + "`n", [System.Text.UTF8Encoding]::new($false))
}
PWSH_EOF
set +e
RUNNER_RC="${rc}" pwsh -NoLogo -NoProfile -NonInteractive -File "${tmp_ps1}"
pwsh_rc=$?
set -e
rm -f "${tmp_ps1}"
if [ "${pwsh_rc}" -ne 0 ]; then
  exit "${pwsh_rc}"
fi

flush_outputs_to_storage() {
  if [ "${AVDBM_OFFLINE_SELFTEST:-0}" = "1" ]; then
    return 0
  fi
  for f in "${LOG_CHUNK_DIR}"/*; do
    [ -f "$f" ] || continue
    local bname
    bname="$(basename "$f")"
    if ! az storage blob upload \
      --account-name "${AVDBM_STORAGE_ACCOUNT}" \
      --container-name "${AVDBM_LOGS_CONTAINER}" \
      --name "${AVDBM_BATCH_ID}/${AVDBM_GROUP_ID}/${bname}" \
      --file "$f" \
      --overwrite true \
      --auth-mode login \
      --no-progress >/dev/null; then
      echo "Error: failed uploading log chunk '${bname}' to ${AVDBM_LOGS_CONTAINER}." >&2
      return 1
    fi
  done

  while IFS= read -r -d '' rfile; do
    local rel_path="${rfile#"${REDACTED_DIR}"/}"
    if [ "${rel_path}" = "runner-${AVDBM_GROUP_ID}.manifest.json" ]; then
      continue
    fi
    if ! az storage blob upload \
      --account-name "${AVDBM_STORAGE_ACCOUNT}" \
      --container-name "${AVDBM_RECORDS_CONTAINER}" \
      --name "${AVDBM_BATCH_ID}/${AVDBM_GROUP_ID}/${rel_path}" \
      --file "${rfile}" \
      --overwrite true \
      --auth-mode login \
      --no-progress >/dev/null; then
      echo "Error: failed uploading redacted artifact '${rel_path}' to ${AVDBM_RECORDS_CONTAINER}." >&2
      return 1
    fi
  done < <(find "${REDACTED_DIR}" -type f -print0 | LC_ALL=C sort -z)

  if ! az storage blob upload \
    --account-name "${AVDBM_STORAGE_ACCOUNT}" \
    --container-name "${AVDBM_RECORDS_CONTAINER}" \
    --name "${AVDBM_BATCH_ID}/${AVDBM_GROUP_ID}/runner-${AVDBM_GROUP_ID}.manifest.json" \
    --file "${MANIFEST_LOCAL_PATH}" \
    --overwrite true \
    --auth-mode login \
    --no-progress >/dev/null; then
    echo "Error: failed uploading manifest to ${AVDBM_RECORDS_CONTAINER}." >&2
    return 1
  fi
}

flush_outputs_to_storage
upload_heartbeat "completed"

# On Layer 2 timeout/kill (124/137/143), exit 0 ONLY after manifest (outcome: deadline-terminated) & logs flush cleanly to avoid ACI restart loops
if [ "${rc}" -eq 124 ] || [ "${rc}" -eq 137 ] || [ "${rc}" -eq 143 ]; then
  exit 0
fi

exit "${rc}"
