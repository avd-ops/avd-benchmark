#!/usr/bin/env bash
# Personal project, not for production, as is; not affiliated with the author's employer, Liquidware or Microsoft. MIT.
# Companion Bash wrapper for Invoke-AvdBenchmark.ps1 (docs/run-anywhere.md).

set -euo pipefail

if [ "${BASH_VERSINFO[0]:-0}" -lt 3 ]; then
  echo "Error: bash 3.2 or later is required." >&2
  exit 2
fi

if ! command -v pwsh >/dev/null 2>&1; then
  echo "Error: PowerShell 7 (pwsh) is required to run Invoke-AvdBenchmark.ps1." >&2
  exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export MSYS_NO_PATHCONV=1

PROFILE_ID="multisession-density"
WORKLOAD_CLASS="medium"
VM_SKU="Standard_E4s_v5"
OS_DISK_TYPE="Premium_LRS"
WDOT_PROFILE="avd-ops-reviewed-v1"
FSLOGIX_EXCLUSIONS="full"
PROFILE_STORAGE_SKU="Premium_ZRS"
CLOUD="commercial"
JOIN_TYPE="entra-joined"
PROFILE_AUTH="entra-kerberos"
NETWORK_EGRESS="nat-gateway"
FEDERALAVD_HANDOFF=""
EMIT_V2_BUNDLE="false"
MEASURED_DATA_PATH=""
WORKSPACE_ID=""
HOST_POOL_NAME=""
WINDOW_HOURS=""
MODE="OfflineFixture"
APPROVAL=""
OUTPUT_PATH=""

while [ "$#" -gt 0 ]; do
  case "$1" in
    --profile)
      PROFILE_ID="$2"
      shift 2
      ;;
    --workload-class)
      WORKLOAD_CLASS="$2"
      shift 2
      ;;
    --vm-sku)
      VM_SKU="$2"
      shift 2
      ;;
    --os-disk-type)
      OS_DISK_TYPE="$2"
      shift 2
      ;;
    --wdot-profile)
      WDOT_PROFILE="$2"
      shift 2
      ;;
    --fslogix-exclusions)
      FSLOGIX_EXCLUSIONS="$2"
      shift 2
      ;;
    --profile-storage-sku)
      PROFILE_STORAGE_SKU="$2"
      shift 2
      ;;
    --cloud)
      CLOUD="$2"
      shift 2
      ;;
    --join-type)
      JOIN_TYPE="$2"
      shift 2
      ;;
    --profile-auth)
      PROFILE_AUTH="$2"
      shift 2
      ;;
    --network-egress)
      NETWORK_EGRESS="$2"
      shift 2
      ;;
    --federalavd-handoff)
      FEDERALAVD_HANDOFF="$2"
      shift 2
      ;;
    --emit-v2-bundle)
      EMIT_V2_BUNDLE="true"
      shift 1
      ;;
    --measured-data-path)
      MEASURED_DATA_PATH="$2"
      shift 2
      ;;
    --workspace-id)
      WORKSPACE_ID="$2"
      shift 2
      ;;
    --host-pool-name)
      HOST_POOL_NAME="$2"
      shift 2
      ;;
    --window-hours)
      WINDOW_HOURS="$2"
      shift 2
      ;;
    --mode)
      MODE="$2"
      shift 2
      ;;
    --sandbox-batch-approval)
      APPROVAL="$2"
      shift 2
      ;;
    --output-path)
      OUTPUT_PATH="$2"
      shift 2
      ;;
    -h|--help)
      echo "Usage: ./scripts/run-benchmark.sh [--profile <id>] [--workload-class <class>] [--vm-sku <sku>] [--os-disk-type <type>] [--cloud <commercial|usgov|ussec|usnat>] [--join-type <type>] [--profile-auth <auth>] [--profile-storage-sku <sku>] [--network-egress <egress>] [--federalavd-handoff <path>] [--measured-data-path <path>] [--workspace-id <id>] [--host-pool-name <name>] [--window-hours <1-168>] [--emit-v2-bundle] [--mode <OfflineFixture|ExistingHostPool|SandboxBatch>] [--sandbox-batch-approval 'go batch <id> \$<total>'] [--output-path <dir>]"
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      exit 2
      ;;
  esac
done

ARGS=(
  -NoLogo
  -NoProfile
  -File "$SCRIPT_DIR/Invoke-AvdBenchmark.ps1"
  -ProfileId "$PROFILE_ID"
  -WorkloadClass "$WORKLOAD_CLASS"
  -VmSku "$VM_SKU"
  -OsDiskType "$OS_DISK_TYPE"
  -WdotProfile "$WDOT_PROFILE"
  -FslogixExclusions "$FSLOGIX_EXCLUSIONS"
  -ProfileStorageSku "$PROFILE_STORAGE_SKU"
  -Cloud "$CLOUD"
  -JoinType "$JOIN_TYPE"
  -ProfileAuth "$PROFILE_AUTH"
  -NetworkEgress "$NETWORK_EGRESS"
  -Mode "$MODE"
)

if [ -n "$FEDERALAVD_HANDOFF" ]; then
  ARGS+=(-FederalAvdHandoffPath "$FEDERALAVD_HANDOFF")
fi

if [ "$EMIT_V2_BUNDLE" = "true" ]; then
  ARGS+=(-EmitV2Bundle)
fi

if [ -n "$MEASURED_DATA_PATH" ]; then
  ARGS+=(-MeasuredDataPath "$MEASURED_DATA_PATH")
fi

if [ -n "$WORKSPACE_ID" ]; then
  ARGS+=(-WorkspaceId "$WORKSPACE_ID")
fi

if [ -n "$HOST_POOL_NAME" ]; then
  ARGS+=(-HostPoolName "$HOST_POOL_NAME")
fi

if [ -n "$WINDOW_HOURS" ]; then
  ARGS+=(-WindowHours "$WINDOW_HOURS")
fi

if [ -n "$APPROVAL" ]; then
  ARGS+=(-SandboxBatchApproval "$APPROVAL")
fi

if [ -n "$OUTPUT_PATH" ]; then
  ARGS+=(-OutputPath "$OUTPUT_PATH")
fi

exec pwsh "${ARGS[@]}"
