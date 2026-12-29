---
name: benchmark-learn
description: "Human-invoked export-handoff pointer for completed avd-benchmark runs. Validates candidate C25 artifacts with Test-AvdBenchmarkResult, blocks non-AVD C25 exports and Windows 365 ExternalAttach across all targets, emits a passive 1-line lifecycleAttestation closeout status, computes local SHA-256, and hands off to avd-assess evidence-learn."
compatibility: "PowerShell 7.2+ with scripts/AvdBenchmark.psm1; hands off to avd-assess/.claude/skills/evidence-learn/"
---

# benchmark-learn

Thin export-handoff pointer for completed `avd-benchmark` runs. Invoked explicitly by an operator after a local or sandbox benchmark run finishes; never runs on a schedule, never mutates Azure resources, never runs teardown commands, and never writes to sibling repositories or opens issues/PRs.

## Scope and Boundaries

- **Thin pointer only:** All `C25` (`avd-benchmark-result/v2`) corpus admission, quarantine, dedup, math, and preview/confirm rules live canonically in `avd-assess` (`.claude/skills/evidence-learn/` and `scripts/preflight_evidence_learn.py`). Do not duplicate `avd-assess` schema checks here.
- **No sibling-repo writes:** This skill inspects a local `<result.json>` in `avd-benchmark` and prints the handoff command and SHA-256 digest for the operator to run inside `avd-assess`.
- **Zero Azure calls:** Read only the local artifact JSON file. Never query Azure ARM, Resource Graph, Log Analytics, or billing meters during handoff.

## Procedure

Run all local checks from the `avd-benchmark` repository root against a candidate `<result.json>` file:

1. **Validate candidate `C25` artifact with `Test-AvdBenchmarkResult`.**
   Load `scripts/AvdBenchmark.psm1` and validate the JSON payload with `Test-AvdBenchmarkResult` (and load `scripts/AvdBenchmarkV2.psm1` for `Export-AvdV2Corpus -ThrowOnQuarantined` when filtering v2 run bundles). Stop if `IsValid` is `$false`.

2. **Block non-AVD `C25` exports and Windows 365 `ExternalAttach` across all targets.**
   - Inspect `platform`, `environment.platform`, and `targetAdapter.platform` (or `TargetAdapter.platform`) in `<result.json>`. If any platform field is present and not `"avd"`, **block** the `C25` export immediately.
   - If the artifact or associated run notes reference Windows 365 `ExternalAttach` (`windows365`, `ExternalAttach`, `byo-external-attach`), **block across all targets** (`evidence/`, `observations/`, `gaps/`, and handoff stubs).
   - Non-`ExternalAttach` observations from non-AVD runs are never exported as `C25`; if public-safe, review them separately as raw `lab-finding` candidates in `avd-assess`.
   - Also reject `source` values `"estate"` or `"fixture"` (and `mode: "OfflineFixture"`) from public `C25` corpus handoff.

3. **Emit a passive 1-line `lifecycleAttestation` closeout status.**
   Read `experiment.lifecycleAttestation` strictly from the local artifact JSON (zero Azure calls or teardown mutations) and print a single status line:
   - When present, report the four local flags:
     `lifecycleAttestation: tornDownClean=<bool> residualMetersZero=<bool> goBatchApproved=<bool> tPlus3Reconciled=<bool>`
   - When absent (or incomplete), print a static checklist reminder instead of querying Azure:
     `lifecycleAttestation: missing in local artifact -- confirm tornDownClean, residualMetersZero, goBatchApproved, and tPlus3Reconciled before corpus promotion.`

4. **Compute local SHA-256 and hand off to `avd-assess` `evidence-learn`.**
   Compute the lowercase SHA-256 digest of `<result.json>` locally:

   ```powershell
   Import-Module ./scripts/AvdBenchmark.psm1 -Force
   $raw = Get-Content -LiteralPath '<result.json>' -Raw
   $doc = $raw | ConvertFrom-Json -Depth 12 -AsHashtable
   $res = Test-AvdBenchmarkResult -InputObject $raw
   if (-not $res.IsValid) { throw ($res.Errors -join '; ') }

   $platforms = @()
   foreach ($candidate in @($doc['platform'], $doc['environment'], $doc['targetAdapter'], $doc['TargetAdapter'])) {
     if ($candidate -is [string] -and -not [string]::IsNullOrWhiteSpace($candidate)) {
       $platforms += $candidate
     } elseif ($candidate -is [System.Collections.IDictionary] -and -not [string]::IsNullOrWhiteSpace([string]$candidate['platform'])) {
       $platforms += [string]$candidate['platform']
     }
   }
   if (@($platforms | Where-Object { $_ -ne 'avd' }).Count -gt 0) {
     throw 'Blocked: non-AVD artifact cannot be exported as C25.'
   }
   if ($raw -match '(?i)windows365|external-?attach|win365_|cpc_|cloudpc_|standard_w365_') {
     throw 'Blocked: Windows 365 ExternalAttach is excluded across all targets.'
   }

   $la = if ($doc['experiment'] -is [System.Collections.IDictionary]) { $doc['experiment']['lifecycleAttestation'] } else { $null }
   if ($la -is [System.Collections.IDictionary]) {
     Write-Output ("lifecycleAttestation: tornDownClean={0} residualMetersZero={1} goBatchApproved={2} tPlus3Reconciled={3}" -f $la['tornDownClean'], $la['residualMetersZero'], $la['goBatchApproved'], $la['tPlus3Reconciled'])
   } else {
     Write-Output 'lifecycleAttestation: missing in local artifact -- confirm tornDownClean, residualMetersZero, goBatchApproved, and tPlus3Reconciled before corpus promotion.'
   }

   $sha256 = (Get-FileHash -LiteralPath '<result.json>' -Algorithm SHA256).Hash.ToLowerInvariant()
   Write-Output "handoff: path=<result.json> sha256=$sha256"
   ```

   Hand `<result.json>` and `$sha256` to `avd-assess/.claude/skills/evidence-learn/`:

   ```powershell
   # Run inside the avd-assess repository checkout:
   py -3 scripts/preflight_evidence_learn.py --input-kind c25-artifact --artifact '<path-to-result.json>'
   ```

   Note: `preflight_evidence_learn.py` independently recomputes the SHA-256 digest from the opened file handle and enforces interactive preview/confirmation (`--confirm-sha256`) before any write in `avd-assess`.

## Verification

Before committing changes to this skill in `avd-benchmark`:

```powershell
pwsh -NoProfile -Command "Invoke-Pester -Path ./tests -CI"
node --test "tests/*.test.mjs"
py -3 -m unittest discover -s tests
```
