/* Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.
   tests/stage2-driver-schema.test.mjs: validates Stage 2 DriverCapture correlation fields in
   contracts/benchmark-run-v2.schema.json (captureBackend, clientDecodedFpsValid, and backward compatibility). */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('..', import.meta.url)));
const schemaPath = join(root, 'contracts', 'benchmark-run-v2.schema.json');

function validateWithPowerShellSchemaValidator(bundleObj) {
  const b64Bundle = Buffer.from(JSON.stringify(bundleObj), 'utf8').toString('base64');
  const psScript = `
    $ErrorActionPreference = 'Stop'
    Import-Module './scripts/runner/AvdBenchmarkRunner.psm1' -Force
    $schema = Read-RunnerJsonSafe -Path './contracts/benchmark-run-v2.schema.json'
    $raw = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64Bundle}'))
    $data = Read-RunnerJsonSafe -RawText $raw
    Test-RunnerJsonSchema -Data $data -Schema $schema -RootSchema $schema -ThrowOnError | Out-Null
    Write-Output 'VALID'
  `;
  return spawnSync('pwsh', ['-NoProfile', '-Command', psScript], {
    cwd: root,
    encoding: 'utf8',
    maxBuffer: 1024 * 1024,
  });
}

function makeBaseRunBundle() {
  const psScript = `
    $ErrorActionPreference = 'Stop'
    Import-Module './scripts/AvdBenchmarkV2.psm1' -Force
    $bundle = New-AvdV2OfflineRunBundle -ScenarioId 'gpu-remoting-ux' -Cloud 'commercial'
    $bundle | ConvertTo-Json -Depth 12 -Compress
  `;
  const res = spawnSync('pwsh', ['-NoProfile', '-Command', psScript], {
    cwd: root,
    encoding: 'utf8',
    maxBuffer: 1024 * 1024,
  });
  assert.equal(res.status, 0, `Failed to build base offline bundle: ${res.stderr}`);
  return JSON.parse(res.stdout.trim());
}

test('benchmark-run-v2.schema.json parses cleanly and defines optional captureBackend and clientDecodedFpsValid', () => {
  const rawBytes = readFileSync(schemaPath);
  assert.equal(rawBytes[0] === 0xef && rawBytes[1] === 0xbb && rawBytes[2] === 0xbf, false, 'Schema must not have UTF-8 BOM');

  const text = rawBytes.toString('utf8');
  assert.doesNotMatch(text, /[^\x00-\x7F]/, 'Schema must be strictly 7-bit ASCII');

  const schema = JSON.parse(text);
  assert.equal(schema.additionalProperties, false);

  const corr = schema.properties?.correlation;
  assert.ok(corr && corr.type === 'object');
  assert.equal(corr.additionalProperties, false);
  assert.deepEqual(corr.required, ['driftRateMsPerMin', 'halfRttUncertaintyMs', 'wireAttributionValid']);

  assert.deepEqual(corr.properties?.captureBackend, { enum: ['dxgi', 'gdi-beacon-only'] });
  assert.deepEqual(corr.properties?.clientDecodedFpsValid, { type: 'boolean' });
});

test('benchmark-run-v2.schema.json accepts backward-compatible and Stage 2 DriverCapture correlation variants, and rejects invalid values', () => {
  const baseBundle = makeBaseRunBundle();

  // Backward-compatible bundle without captureBackend or clientDecodedFpsValid
  const legacyBundle = structuredClone(baseBundle);
  delete legacyBundle.correlation.captureBackend;
  delete legacyBundle.correlation.clientDecodedFpsValid;
  const legacyRes = validateWithPowerShellSchemaValidator(legacyBundle);
  assert.equal(legacyRes.status, 0, `Legacy bundle without Stage 2 correlation fields must validate: ${legacyRes.stderr}`);

  // DXGI capture backend + valid FPS
  const dxgiBundle = structuredClone(baseBundle);
  dxgiBundle.correlation.captureBackend = 'dxgi';
  dxgiBundle.correlation.clientDecodedFpsValid = true;
  const dxgiRes = validateWithPowerShellSchemaValidator(dxgiBundle);
  assert.equal(dxgiRes.status, 0, `DXGI bundle must validate: ${dxgiRes.stderr}`);

  // GDI beacon-only fallback + clientDecodedFpsValid: false
  const gdiBundle = structuredClone(baseBundle);
  gdiBundle.correlation.captureBackend = 'gdi-beacon-only';
  gdiBundle.correlation.clientDecodedFpsValid = false;
  const gdiRes = validateWithPowerShellSchemaValidator(gdiBundle);
  assert.equal(gdiRes.status, 0, `GDI beacon-only bundle must validate: ${gdiRes.stderr}`);

  // Reject invalid enum values for captureBackend
  for (const badBackend of ['software', 'd3d11', '', 123, null]) {
    const badBundle = structuredClone(baseBundle);
    badBundle.correlation.captureBackend = badBackend;
    const res = validateWithPowerShellSchemaValidator(badBundle);
    assert.notEqual(res.status, 0, `Invalid captureBackend=${JSON.stringify(badBackend)} must be rejected`);
  }

  // Reject non-boolean clientDecodedFpsValid
  for (const badValid of ['true', 'false', 1, 0, null]) {
    const badBundle = structuredClone(baseBundle);
    badBundle.correlation.clientDecodedFpsValid = badValid;
    const res = validateWithPowerShellSchemaValidator(badBundle);
    assert.notEqual(res.status, 0, `Invalid clientDecodedFpsValid=${JSON.stringify(badValid)} must be rejected`);
  }

  // Reject unknown property inside correlation (additionalProperties: false)
  const extraPropBundle = structuredClone(baseBundle);
  extraPropBundle.correlation.unknownStage2Prop = 'bad';
  const extraRes = validateWithPowerShellSchemaValidator(extraPropBundle);
  assert.notEqual(extraRes.status, 0, 'Unknown property inside correlation must be rejected by additionalProperties: false');
});

test('benchmark-run-v2.schema.json enforces Windows 365 ExternalAttach, non-SYSTEM capabilities, and frontline licensingBasis rules', () => {
  const schema = JSON.parse(readFileSync(schemaPath, 'utf8'));
  const licensingBasis = schema.properties?.covariates?.properties?.licensingBasis?.enum ?? [];
  for (const expected of ['avd-per-user-access', 'm365-e3-e5', 'vda-addon', 'byol-excluded', 'none', 'frontline-shared', 'frontline-dedicated']) {
    assert.ok(licensingBasis.includes(expected), `licensingBasis must include ${expected}`);
  }

  const baseBundle = makeBaseRunBundle();
  const win365Bundle = structuredClone(baseBundle);
  win365Bundle.platform = 'windows365';
  win365Bundle.mode = 'ExternalAttach';
  win365Bundle.source = 'lab';
  win365Bundle.hostPoolManagement = 'external';
  win365Bundle.executionTransport = 'rdp-session-harness';
  win365Bundle.inferenceClass = 'observational-only';
  win365Bundle.costNormalizationStatus = 'unavailable-byo';
  win365Bundle.scenario.arm = 'single';
  win365Bundle.capabilities.systemPrivilegeStaging = false;
  win365Bundle.capabilities.hostTenancyVisibility = false;
  win365Bundle.covariates.sessionModel = 'single-session-persistent';
  win365Bundle.covariates.billingModel = 'per-user-monthly';
  win365Bundle.covariates.licensingBasis = 'frontline-shared';
  win365Bundle.hardwareDescriptor.vmSku = 'Win365_4vCPU_16GB_256GB';

  const validRes = validateWithPowerShellSchemaValidator(win365Bundle);
  assert.equal(validRes.status, 0, `Valid Windows 365 ExternalAttach bundle must validate: ${validRes.stderr}`);

  const dedicatedBundle = structuredClone(win365Bundle);
  dedicatedBundle.covariates.licensingBasis = 'frontline-dedicated';
  dedicatedBundle.executionTransport = 'manual-ingest';
  const dedicatedRes = validateWithPowerShellSchemaValidator(dedicatedBundle);
  assert.equal(dedicatedRes.status, 0, `Valid Windows 365 frontline-dedicated bundle must validate: ${dedicatedRes.stderr}`);

  const badSandbox = structuredClone(win365Bundle);
  badSandbox.mode = 'SandboxBatch';
  assert.notEqual(validateWithPowerShellSchemaValidator(badSandbox).status, 0, 'windows365 SandboxBatch must be rejected');

  const badTransport = structuredClone(win365Bundle);
  badTransport.executionTransport = 'azure-run-command';
  assert.notEqual(validateWithPowerShellSchemaValidator(badTransport).status, 0, 'windows365 azure-run-command must be rejected');

  const badPrivilege = structuredClone(win365Bundle);
  badPrivilege.capabilities.systemPrivilegeStaging = true;
  assert.notEqual(validateWithPowerShellSchemaValidator(badPrivilege).status, 0, 'windows365 systemPrivilegeStaging: true must be rejected');

  const badTenancy = structuredClone(win365Bundle);
  badTenancy.capabilities.hostTenancyVisibility = true;
  assert.notEqual(validateWithPowerShellSchemaValidator(badTenancy).status, 0, 'windows365 hostTenancyVisibility: true must be rejected');
});
