#!/usr/bin/env bash
# Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.
# Hardened DetachedAci entrypoint: pinned git verification, runtime approval/step SHA-256 checks,
# non-mutating negative tamper probes, t=0 heartbeat, and Layer 2 timeout wrapper.

set -euo pipefail

require_env() {
  local name="$1"
  if [ -z "${!name:-}" ]; then
    echo "Error: required environment variable ${name} is missing or empty." >&2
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

if [[ ! "${AVDBM_RUNNER_COMMIT}" =~ ^[0-9a-f]{40}$ ]]; then
  echo "Error: AVDBM_RUNNER_COMMIT must be a 40-character lowercase hex SHA." >&2
  exit 1
fi

if [[ ! "${AVDBM_T_KILL_EPOCH_UTC}" =~ ^[0-9]+$ ]]; then
  echo "Error: AVDBM_T_KILL_EPOCH_UTC must be an integer Unix epoch timestamp." >&2
  exit 1
fi

ORIGIN_REGEX='^https://([A-Za-z0-9.-]+)/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)(\.git)?$'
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

RUN_ROOT="${AVDBM_RUN_ROOT:-/tmp/avdbm-run}"
WORK_DIR="${AVDBM_WORK_DIR:-${RUN_ROOT}/repo}"
STATE_DIR="${RUN_ROOT}/state"
RUN_OUTPUT_DIR="${RUN_ROOT}/out"
REDACTED_DIR="${RUN_ROOT}/redacted"
LOG_CHUNK_DIR="${RUN_ROOT}/log-chunks"
mkdir -p "${RUN_ROOT}" "${STATE_DIR}" "${RUN_OUTPUT_DIR}" "${REDACTED_DIR}" "${LOG_CHUNK_DIR}"

if [ ! -d "${WORK_DIR}/.git" ]; then
  git "${GIT_HARDENED_ARGS[@]}" clone --no-checkout --filter=blob:none "${AVDBM_REPO_URL}" "${WORK_DIR}"
fi

ORIGIN_URL="$(git -C "${WORK_DIR}" "${GIT_HARDENED_ARGS[@]}" remote get-url origin)"
if [[ ! "${ORIGIN_URL}" =~ ${ORIGIN_REGEX} ]]; then
  echo "Error: git origin URL failed allowlist regex check." >&2
  exit 1
fi
ORIGIN_HOST="${BASH_REMATCH[1]}"
ORIGIN_OWNER="${BASH_REMATCH[2]}"
if [ "${ORIGIN_HOST}" != "${AVDBM_REPO_HOST}" ] || [ "${ORIGIN_OWNER}" != "${AVDBM_REPO_OWNER}" ]; then
  echo "Error: git origin (${ORIGIN_URL}) does not match AVDBM_REPO_URL (${AVDBM_REPO_URL})." >&2
  exit 1
fi

git -C "${WORK_DIR}" "${GIT_HARDENED_ARGS[@]}" fetch --depth=1 origin "${AVDBM_RUNNER_COMMIT}"
git -C "${WORK_DIR}" "${GIT_HARDENED_ARGS[@]}" checkout --force "${AVDBM_RUNNER_COMMIT}"

HEAD_SHA="$(git -C "${WORK_DIR}" "${GIT_HARDENED_ARGS[@]}" rev-parse --verify HEAD)"
if [ "${HEAD_SHA}" != "${AVDBM_RUNNER_COMMIT}" ]; then
  echo "Error: checked-out HEAD (${HEAD_SHA}) != AVDBM_RUNNER_COMMIT (${AVDBM_RUNNER_COMMIT})." >&2
  exit 1
fi

git -C "${WORK_DIR}" "${GIT_HARDENED_ARGS[@]}" fsck --strict --no-dangling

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
MANIFEST_LOCAL_PATH="${RUN_OUTPUT_DIR}/runner-${AVDBM_GROUP_ID}.manifest.json"
HEARTBEAT_LOCAL_PATH="${STATE_DIR}/heartbeat.json"
RAW_LOG_PATH="${STATE_DIR}/runner-raw.log"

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
fi

# Runtime verification of approval.json, batch digests, and steps[] SHA-256 hashes
pwsh -NoLogo -NoProfile -Command "
  Set-StrictMode -Version Latest
  \$ErrorActionPreference = 'Stop'
  Import-Module (Join-Path '${WORK_DIR}' 'scripts/runner/AvdBenchmarkRunner.psm1') -Force
  \$batchSchema = Read-RunnerJsonSafe -Path (Join-Path '${WORK_DIR}' 'contracts/benchmark-batch.schema.json')
  \$approvalSchema = Read-RunnerJsonSafe -Path (Join-Path '${WORK_DIR}' 'contracts/approval.schema.json')
  \$batch = Read-RunnerJsonSafe -Path '${BATCH_LOCAL_PATH}'
  [void](Test-RunnerJsonSchema -Data \$batch -Schema \$batchSchema -RootSchema \$batchSchema -ThrowOnError)
  \$approval = Read-RunnerJsonSafe -Path '${APPROVAL_LOCAL_PATH}'
  [void](Test-RunnerJsonSchema -Data \$approval -Schema \$approvalSchema -RootSchema \$approvalSchema -ThrowOnError)
  [void](Test-RunnerApprovalRecord -Approval \$approval -BatchConfig \$batch)
  \$allowedOwners = @(if (\$batch.Contains('allowedRepoOwners') -and \$null -ne \$batch['allowedRepoOwners']) { \$batch['allowedRepoOwners'] })
  if (@(\$allowedOwners).Count -eq 0 -or -not (@(\$allowedOwners) -contains '${ORIGIN_OWNER}')) {
    throw 'Git origin owner ${ORIGIN_OWNER} is not in batch allowedRepoOwners.'
  }
  foreach (\$bg in @(\$batch['groups'])) {
    \$sRepo = [string]\$bg['codeHashes']['sourceRepo']
    \$sOwner = (\$sRepo -split '/')[0]
    if (-not (@(\$allowedOwners) -contains \$sOwner)) {
      throw \"Group sourceRepo '\$sRepo' owner is not in batch allowedRepoOwners.\"
    }
  }
  \$group = @(\$batch['groups'] | Where-Object { \$_['groupId'] -eq '${AVDBM_GROUP_ID}' }) | Select-Object -First 1
  if (\$null -eq \$group) { throw 'Group ${AVDBM_GROUP_ID} not found in batch.' }
  \$epSha = Get-RunnerSha256Hex -Path (Join-Path '${WORK_DIR}' 'scripts/runner/entrypoint.sh')
  if (\$epSha -ne [string]\$group['codeHashes']['entrypointSha256']) {
    throw 'entrypoint.sh SHA-256 mismatch against pinned group codeHashes.entrypointSha256.'
  }
  \$runnerSha = Get-RunnerSha256Hex -Path (Join-Path '${WORK_DIR}' 'scripts/runner/Invoke-AvdBenchmarkBatch.ps1')
  if (\$runnerSha -ne [string]\$group['codeHashes']['runnerScriptSha256']) {
    throw 'Invoke-AvdBenchmarkBatch.ps1 SHA-256 mismatch against pinned group codeHashes.runnerScriptSha256.'
  }
  foreach (\$st in @(\$group['steps'])) {
    \$rel = [string]\$st['scriptPath']
    \$full = [System.IO.Path]::GetFullPath((Join-Path '${WORK_DIR}' \$rel))
    \$root = [System.IO.Path]::GetFullPath('${WORK_DIR}').TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
    if (-not \$full.StartsWith(\$root, [System.StringComparison]::OrdinalIgnoreCase)) {
      throw \"Step scriptPath escapes repo root: \$rel\"
    }
    \$actualSha = Get-RunnerSha256Hex -Path \$full
    if (\$actualSha -ne [string]\$st['sha256']) {
      throw \"Step SHA-256 mismatch for \$rel\"
    }
  }
"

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
    pwsh -NoLogo -NoProfile -Command "
      Set-StrictMode -Version Latest
      \$ErrorActionPreference = 'Stop'
      Import-Module (Join-Path '${WORK_DIR}' 'scripts/runner/AvdBenchmarkRunner.psm1') -Force
      \$p = Read-RunnerJsonSafe -Path '${perms_file}'
      foreach (\$entry in @(\$p['value'])) {
        foreach (\$act in @(\$entry['actions'])) {
          if (\$act -eq '*' -or \$act -match 'Microsoft\.Authorization/roleAssignments/write' -or \$act -match 'Microsoft\.Automation/') {
            throw \"Disallowed guard permission detected: \$act\"
          }
        }
      }
    "
  fi
}

upload_heartbeat() {
  local hb_state="$1"
  local ts_utc
  ts_utc="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  pwsh -NoLogo -NoProfile -Command "
    Set-StrictMode -Version Latest
    \$ErrorActionPreference = 'Stop'
    Import-Module (Join-Path '${WORK_DIR}' 'scripts/runner/AvdBenchmarkRunner.psm1') -Force
    \$hb = [ordered]@{
      schema       = 'avd-detached-heartbeat/v1'
      batchId      = '${AVDBM_BATCH_ID}'
      groupId      = '${AVDBM_GROUP_ID}'
      runnerCommit = '${AVDBM_RUNNER_COMMIT}'
      timestampUtc = '${ts_utc}'
      state        = '${hb_state}'
    }
    \$txt = Protect-RunnerRedactedText -Text (ConvertTo-RunnerCanonicalJson -InputObject \$hb)
    \$bytes = [System.Text.UTF8Encoding]::new(\$false).GetBytes(\$txt + \"\`n\")
    [void](Test-RunnerRedactedBytes -Bytes \$bytes -ContextLabel 'heartbeat')
    [System.IO.File]::WriteAllBytes('${HEARTBEAT_LOCAL_PATH}', \$bytes)
  "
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

set +e
timeout --signal=TERM --kill-after=5m "${T_KILL_SECONDS}s" \
  pwsh -NoLogo -NoProfile -File "${WORK_DIR}/scripts/runner/Invoke-AvdBenchmarkBatch.ps1" \
    -BatchFile "${BATCH_LOCAL_PATH}" \
    -ApprovalFile "${APPROVAL_LOCAL_PATH}" \
    -GroupId "${AVDBM_GROUP_ID}" \
    -RequireUnattended \
    -OutputPath "${RUN_OUTPUT_DIR}" \
    -ManifestOutputPath "${MANIFEST_LOCAL_PATH}" \
    -RedactedArtifactDir "${REDACTED_DIR}" \
    -LogChunkDirectory "${LOG_CHUNK_DIR}" \
    > "${RAW_LOG_PATH}" 2>&1
rc=$?
set -e

# Scrub final raw log chunk and flush manifest accurately
FINAL_LOG_CHUNK="${LOG_CHUNK_DIR}/chunk-final.log"
pwsh -NoLogo -NoProfile -Command "
  Set-StrictMode -Version Latest
  \$ErrorActionPreference = 'Stop'
  Import-Module (Join-Path '${WORK_DIR}' 'scripts/runner/AvdBenchmarkRunner.psm1') -Force
  \$raw = if (Test-Path -LiteralPath '${RAW_LOG_PATH}') { [System.IO.File]::ReadAllText('${RAW_LOG_PATH}') } else { '' }
  \$redacted = Protect-RunnerRedactedText -Text \$raw
  \$bytes = [System.Text.UTF8Encoding]::new(\$false).GetBytes(\$redacted)
  [void](Test-RunnerRedactedBytes -Bytes \$bytes -ContextLabel 'entrypoint-final-log')
  [System.IO.File]::WriteAllBytes('${FINAL_LOG_CHUNK}', \$bytes)

  \$rcInt = [int]${rc}
  \$isTimeoutKill = (\$rcInt -eq 124 -or \$rcInt -eq 137 -or \$rcInt -eq 143)
  \$chunksList = [System.Collections.Generic.List[object]]::new()
  foreach (\$f in @(Get-ChildItem -LiteralPath '${LOG_CHUNK_DIR}' -File | Sort-Object Name)) {
    \$fb = [System.IO.File]::ReadAllBytes(\$f.FullName)
    [void](Test-RunnerRedactedBytes -Bytes \$fb -ContextLabel \$f.Name)
    \$chunksList.Add([ordered]@{ name = \$f.Name; sha256 = (Get-RunnerSha256Hex -Bytes \$fb) })
  }
  \$chunks = \$chunksList.ToArray()

  if (\$isTimeoutKill -or -not (Test-Path -LiteralPath '${MANIFEST_LOCAL_PATH}' -PathType Leaf)) {
    \$outcomeVal = if (\$isTimeoutKill) { 'deadline-terminated' } elseif (\$rcInt -eq 0) { 'failed' } else { 'failed' }
    \$m = [ordered]@{
      schema                 = 'avd-detached-manifest/v1'
      batchId                = '${AVDBM_BATCH_ID}'
      groupId                = '${AVDBM_GROUP_ID}'
      executionMode          = 'detached-aci'
      outcome                = \$outcomeVal
      exitCode               = \$rcInt
      completedAtUtc         = [DateTimeOffset]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
      redactedArtifactSha256 = \$null
      inventoryOutcome       = 'unknown'
      logChunks              = \$chunks
    }
    \$txt = ConvertTo-RunnerCanonicalJson -InputObject \$m
    [System.IO.File]::WriteAllText('${MANIFEST_LOCAL_PATH}', \$txt + \"\`n\", [System.Text.UTF8Encoding]::new(\$false))
  }
  elseif (\$rcInt -ne 0) {
    \$existing = Read-RunnerJsonSafe -Path '${MANIFEST_LOCAL_PATH}'
    if ([string]\$existing['outcome'] -eq 'passed') {
      \$existing['outcome'] = 'failed'
    }
    \$existing['logChunks'] = \$chunks
    \$txt = ConvertTo-RunnerCanonicalJson -InputObject \$existing
    [System.IO.File]::WriteAllText('${MANIFEST_LOCAL_PATH}', \$txt + \"\`n\", [System.Text.UTF8Encoding]::new(\$false))
  }
  else {
    \$existing = Read-RunnerJsonSafe -Path '${MANIFEST_LOCAL_PATH}'
    \$existing['logChunks'] = \$chunks
    \$txt = ConvertTo-RunnerCanonicalJson -InputObject \$existing
    [System.IO.File]::WriteAllText('${MANIFEST_LOCAL_PATH}', \$txt + \"\`n\", [System.Text.UTF8Encoding]::new(\$false))
  }
"

flush_outputs_to_storage() {
  if [ "${AVDBM_OFFLINE_SELFTEST:-0}" = "1" ]; then
    return 0
  fi
  for f in "${LOG_CHUNK_DIR}"/*; do
    [ -f "$f" ] || continue
    local bname
    bname="$(basename "$f")"
    az storage blob upload \
      --account-name "${AVDBM_STORAGE_ACCOUNT}" \
      --container-name "${AVDBM_LOGS_CONTAINER}" \
      --name "${AVDBM_BATCH_ID}/${AVDBM_GROUP_ID}/${bname}" \
      --file "$f" \
      --overwrite true \
      --auth-mode login \
      --no-progress >/dev/null
  done
  az storage blob upload \
    --account-name "${AVDBM_STORAGE_ACCOUNT}" \
    --container-name "${AVDBM_RECORDS_CONTAINER}" \
    --name "${AVDBM_BATCH_ID}/${AVDBM_GROUP_ID}/runner-${AVDBM_GROUP_ID}.manifest.json" \
    --file "${MANIFEST_LOCAL_PATH}" \
    --overwrite true \
    --auth-mode login \
    --no-progress >/dev/null
}

flush_outputs_to_storage
upload_heartbeat "completed"

# On Layer 2 timeout/kill (124/137/143), exit 0 ONLY after manifest (outcome: deadline-terminated) & logs flush cleanly to avoid ACI restart loops
if [ "${rc}" -eq 124 ] || [ "${rc}" -eq 137 ] || [ "${rc}" -eq 143 ]; then
  exit 0
fi

exit "${rc}"
