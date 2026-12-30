/* Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.
   tests/runner-canonical.test.mjs: verifies byte-identical canonical JSON and SHA-256 digests
   between Node.js and PowerShell AvdBenchmarkRunner.psm1, plus structural & leak checks for Track A contracts. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('..', import.meta.url)));

function canonicalize(val) {
  if (val === null) return 'null';
  if (typeof val === 'boolean') return val ? 'true' : 'false';
  if (typeof val === 'number') {
    if (!Number.isFinite(val)) {
      throw new Error('Non-finite JSON number cannot be canonicalized.');
    }
    if (Object.is(val, -0)) return '0';
    return JSON.stringify(val);
  }
  if (typeof val === 'string') {
    return JSON.stringify(val);
  }
  if (Array.isArray(val)) {
    return `[${val.map((item) => canonicalize(item)).join(',')}]`;
  }
  if (typeof val === 'object') {
    const keys = Object.keys(val).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const parts = keys.map((k) => `${JSON.stringify(k)}:${canonicalize(val[k])}`);
    return `{${parts.join(',')}}`;
  }
  throw new Error(`Unsupported value type: ${typeof val}`);
}

function sha256Hex(str) {
  return createHash('sha256').update(Buffer.from(str, 'utf8')).digest('hex');
}

function computeBatchDigestsJs(batchObj, sutConfigObj = null, sutWrittenEst = null) {
  const cleanBatch = structuredClone(batchObj);
  for (const key of ['batchHash', 'batchEstimateDigest', 'approval', 'signature']) {
    delete cleanBatch[key];
  }
  if (cleanBatch.writtenCostEstimate && typeof cleanBatch.writtenCostEstimate === 'object') {
    delete cleanBatch.writtenCostEstimate.pricedAtUtc;
  }
  const batchHash = sha256Hex(canonicalize(cleanBatch));

  const execMode = batchObj.executionMode;
  const estGroups = (batchObj.groups || []).map((g) => {
    const out = {
      groupId: g.groupId,
      region: g.region,
      estimatedHours: g.estimatedHours,
      trialParams: structuredClone(g.trialParams),
    };
    if (execMode === 'detached-aci' && g.runnerMaxUsd !== undefined && g.runnerMaxUsd !== null) {
      out.runnerMaxUsd = g.runnerMaxUsd;
    }
    return out;
  });

  const cleanEst = batchObj.writtenCostEstimate ? structuredClone(batchObj.writtenCostEstimate) : {};
  delete cleanEst.pricedAtUtc;
  delete cleanEst.sutEstimateDigest;

  const estInput = {
    schema: batchObj.schema,
    batchId: batchObj.batchId,
    executionMode: execMode,
    cloudProfile: batchObj.cloudProfile,
    groups: estGroups,
    writtenCostEstimate: cleanEst,
  };
  const batchEstimateDigest = sha256Hex(canonicalize(estInput));

  let sutEstimateDigest = null;
  if (sutConfigObj && sutWrittenEst) {
    const cleanSutEst = structuredClone(sutWrittenEst);
    delete cleanSutEst.pricedAtUtc;
    delete cleanSutEst.estimateDigest;
    delete cleanSutEst.goBatchRef;
    sutEstimateDigest = sha256Hex(canonicalize({
      resolvedConfig: sutConfigObj,
      writtenCostEstimate: cleanSutEst,
    }));
  } else if (batchObj.lifecycleChain && typeof batchObj.lifecycleChain.sutEstimateDigest === 'string') {
    sutEstimateDigest = batchObj.lifecycleChain.sutEstimateDigest;
  }

  return { batchHash, batchEstimateDigest, sutEstimateDigest };
}

function runPwshJson(psCommand) {
  const res = spawnSync('pwsh', ['-NoProfile', '-Command', psCommand], {
    cwd: root,
    encoding: 'utf8',
    maxBuffer: 1024 * 1024,
  });
  assert.equal(res.status, 0, `pwsh exited ${res.status}: ${res.stderr}\n${res.stdout}`);
  return JSON.parse(res.stdout.trim());
}

const SAMPLE_COMMIT = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
const SAMPLE_SHA256_A = '1'.repeat(64);
const SAMPLE_SHA256_B = '2'.repeat(64);
const SAMPLE_SHA256_C = '3'.repeat(64);
const GUARD_SUB = '11111111-1111-1111-1111-111111111111';
const TARGET_SUB = '22222222-2222-2222-2222-222222222222';

function makeSampleBatch(mode = 'detached-aci') {
  const group = {
    groupId: 'grp-01',
    executionClass: mode === 'detached-aci' ? 'unattended' : 'attended',
    region: 'eastus2',
    estimatedHours: 2.5,
    codeHashes: {
      sourceRepo: 'avd-ops/avd-benchmark',
      sourceSha: SAMPLE_COMMIT,
      runnerScriptSha256: SAMPLE_SHA256_A,
      entrypointSha256: SAMPLE_SHA256_B,
    },
    trialParams: {
      experimentMode: 'FixedDensityAB',
      trialsPerArm: 7,
      driverVmSku: 'Standard_D4s_v5',
      driverCount: 2,
      requiresSidecar: true,
      sidecarVmSku: 'Standard_B2s',
      workloadClass: 'medium',
      profileId: 'multisession-density',
    },
    steps: [
      {
        stepId: 'run-trials',
        scriptPath: 'scripts/runner/Invoke-AvdBenchmarkBatch.ps1',
        sha256: SAMPLE_SHA256_C,
        timeoutMinutes: 180,
      },
    ],
  };
  if (mode === 'detached-aci') {
    group.runnerMaxUsd = 0.36;
  }

  const batch = {
    schema: 'benchmark-batch/v1',
    batchId: 'b20261226-0900',
    executionMode: mode,
    guardTopology: 'two-sub',
    allowSingleSubSubscriptionScope: false,
    cloudProfile: 'commercial',
    maxDriverVms: 4,
    runnerCommit: SAMPLE_COMMIT,
    guardSubscriptionId: GUARD_SUB,
    targetSubscriptionId: TARGET_SUB,
    allowedRepoOwners: ['avd-ops'],
    groups: [group],
    writtenCostEstimate: {
      schema: 'written-batch-cost-estimate/v1',
      currency: 'USD',
      pricedAtUtc: '2026-12-26T00:00:00Z',
      priceSource: 'azure-retail-prices-snapshot',
      driverFleetUsd: 2.5,
      sidecarUsd: 0.3,
      detachedRunnerUsd: mode === 'detached-aci' ? 0.36 : 0,
      networkingAndRegistryUsd: 1.25,
      automationAndStandingGuardUsd: 0.14,
      monitoringAndOverrunUsd: 5.1,
      sutEstimateUsd: 10.0,
      totalCeilingUsd: mode === 'detached-aci' ? 19.65 : 19.29,
      lines: [
        {
          meterKey: 'vm:Standard_D4s_v5',
          category: 'driver-fleet',
          region: 'eastus2',
          quantity: 2,
          hours: 6.083333,
          unit: '1 Hour',
          unitPrice: 0.192,
          subtotalUsd: 2.34,
          source: 'azure-retail-prices-snapshot',
        },
      ],
    },
  };
  if (mode === 'detached-aci') {
    batch.containerImageDigest = `mcr.microsoft.com/azure-powershell:17.1.0-ubuntu-24.04@sha256:${SAMPLE_SHA256_A}`;
  }
  return batch;
}

test('Node canonicalize matches PowerShell ConvertTo-RunnerCanonicalJson byte-for-byte across edge cases', () => {
  const edgePayload = {
    zKey: true,
    aKey: false,
    nullKey: null,
    emptyArr: [],
    emptyObj: {},
    unicode: 'Caf\u00e9 \u6771\u4eac \ud83d\ude80',
    specialChars: '+ < > & \' " \\ \b \f \n \r \t \u0001 \u001f',
    nums: {
      decTrim: 12.5,
      intFromDec: 10,
      negZero: -0,
      zero: 0,
      negDec: -42.125,
      tinyFixed: 0.000001,
      tinySci: 1e-7,
      largeFixed: 1e20,
      largeSci: 1e21,
      nested: [{ b: 2, a: 1 }, { d: 'x', c: 'y' }],
    },
  };

  const nodeCanon = canonicalize(edgePayload);
  const nodeSha = sha256Hex(nodeCanon);

  const b64Input = Buffer.from(JSON.stringify(edgePayload), 'utf8').toString('base64');
  const psScript = `
    $ErrorActionPreference = 'Stop'
    Import-Module './scripts/runner/AvdBenchmarkRunner.psm1' -Force
    $raw = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64Input}'))
    $parsed = Read-RunnerJsonSafe -RawText $raw
    # Also inject PowerShell explicit decimal trailing zeros and -0.0
    $parsed['psDecTrim'] = [decimal]12.50
    $parsed['psIntDec'] = [decimal]10.00
    $parsed['psNegZero'] = [double](-0.0)
    $canonMain = ConvertTo-RunnerCanonicalJson -InputObject (Read-RunnerJsonSafe -RawText $raw)
    $wrappedDict = [psobject]::new(([ordered]@{ z = [psobject]'hello'; a = [psobject]42 }))
    $canonWrapped = ConvertTo-RunnerCanonicalJson -InputObject $wrappedDict
    $canonExtra = ConvertTo-RunnerCanonicalJson -InputObject ([ordered]@{ psDecTrim = [decimal]12.50; psIntDec = [decimal]10.00; psNegZero = [double](-0.0) })
    [ordered]@{
      canonMain = $canonMain
      shaMain = Get-RunnerSha256Hex -Text $canonMain
      canonWrapped = $canonWrapped
      canonExtra = $canonExtra
    } | ConvertTo-Json -Compress
  `;
  const psOut = runPwshJson(psScript);
  assert.equal(psOut.canonMain, nodeCanon);
  assert.equal(psOut.shaMain, nodeSha);
  assert.equal(psOut.canonWrapped, '{"a":42,"z":"hello"}');
  assert.equal(psOut.canonExtra, '{"psDecTrim":12.5,"psIntDec":10,"psNegZero":0}');
});

test('Get-RunnerBatchDigests matches JS golden vectors for local and detached-aci and isolates derived/volatile fields', () => {
  const sutCfg = { schema: 'deploy-config/v1', cloud: 'commercial', location: 'eastus2' };
  const sutEst = { schema: 'written-cost-estimate/v2', totalCeilingUsd: 10.0, pricedAtUtc: '2026-12-26T00:00:00Z', estimateDigest: 'f'.repeat(64), goBatchRef: 'go batch lab $10' };

  for (const mode of ['detached-aci', 'local']) {
    const base = makeSampleBatch(mode);
    const mutated = structuredClone(base);
    mutated.batchHash = 'a'.repeat(64);
    mutated.batchEstimateDigest = 'b'.repeat(64);
    mutated.approval = { nonce: 'c'.repeat(64) };
    mutated.signature = 'sig-ignored';
    mutated.writtenCostEstimate.pricedAtUtc = '2027-01-15T12:34:56Z';

    const withSutDigest = structuredClone(mutated);
    withSutDigest.writtenCostEstimate.sutEstimateDigest = 'd'.repeat(64);

    const jsBase = computeBatchDigestsJs(base, sutCfg, sutEst);
    const jsMut = computeBatchDigestsJs(mutated, sutCfg, { ...sutEst, pricedAtUtc: '2027-02-01T00:00:00Z' });
    const jsWithSut = computeBatchDigestsJs(withSutDigest, sutCfg, sutEst);

    assert.equal(jsMut.batchHash, jsBase.batchHash, `${mode}: batchHash invariant under derived/pricedAtUtc mutations`);
    assert.equal(jsMut.batchEstimateDigest, jsBase.batchEstimateDigest, `${mode}: batchEstimateDigest invariant`);
    assert.equal(jsWithSut.batchEstimateDigest, jsBase.batchEstimateDigest, `${mode}: batchEstimateDigest invariant under sutEstimateDigest mutation`);
    assert.equal(jsMut.sutEstimateDigest, jsBase.sutEstimateDigest, `${mode}: sutEstimateDigest invariant`);
    assert.notEqual(jsBase.batchHash, jsBase.batchEstimateDigest);
    assert.notEqual(jsBase.batchEstimateDigest, jsBase.sutEstimateDigest);

    const b64Batch = Buffer.from(JSON.stringify(withSutDigest), 'utf8').toString('base64');
    const b64SutCfg = Buffer.from(JSON.stringify(sutCfg), 'utf8').toString('base64');
    const b64SutEst = Buffer.from(JSON.stringify(sutEst), 'utf8').toString('base64');

    const psRes = runPwshJson(`
      $ErrorActionPreference = 'Stop'
      Import-Module './scripts/runner/AvdBenchmarkRunner.psm1' -Force
      $b = Read-RunnerJsonSafe -RawText ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64Batch}')))
      $sc = Read-RunnerJsonSafe -RawText ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64SutCfg}')))
      $se = Read-RunnerJsonSafe -RawText ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64SutEst}')))
      $d = Get-RunnerBatchDigests -BatchObject $b -SutConfigObject $sc -SutWrittenCostEstimate $se
      [ordered]@{
        batchHash = $d.BatchHash
        batchEstimateDigest = $d.BatchEstimateDigest
        sutEstimateDigest = $d.SutEstimateDigest
      } | ConvertTo-Json -Compress
    `);

    assert.equal(psRes.batchHash, jsWithSut.batchHash, `${mode}: PowerShell BatchHash must equal JS`);
    assert.equal(psRes.batchEstimateDigest, jsBase.batchEstimateDigest, `${mode}: PowerShell BatchEstimateDigest must equal JS (isolated from sutEstimateDigest)`);
    assert.equal(psRes.sutEstimateDigest, jsBase.sutEstimateDigest, `${mode}: PowerShell SutEstimateDigest must equal JS`);
  }
});

test('Track A contracts are strict UTF-8 without BOM, leak-free, and valid against schema constraints', () => {
  const supportedKeywords = new Set([
    '$schema', '$id', 'title', 'description', 'default', '$comment',
    'type', 'const', 'enum', 'required', 'properties', 'propertyNames',
    'items', 'uniqueItems', 'minItems', 'maxItems', 'maxProperties',
    'minLength', 'maxLength', 'minimum', 'exclusiveMinimum', 'maximum',
    'pattern', 'format', 'additionalProperties', 'not', '$defs', '$ref',
    'allOf', 'if', 'then', 'else',
  ]);

  const contractFiles = [
    'contracts/benchmark-batch.schema.json',
    'contracts/approval.schema.json',
    'contracts/runner-assignable-roles.json',
    'contracts/runner-retail-prices.snapshot.json',
  ];

  const guidRe = /[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/g;
  const knownPublicRoleGuids = new Set([
    'b24988ac-6180-42a0-ab88-20f7382dd24c',
    'acdd72a7-3385-48ef-bd42-f606fba81ae7',
    'ba92f5b4-2d11-453d-a403-e96b0029c9fe',
    '2a2b9908-6ea1-4ae2-8e65-a410df84e7d1',
    '4633458b-17de-408a-b874-0445c86b69e6',
    '14b46e9e-c2b7-41b4-b07b-48a6ebf60603',
    '9980e02c-c2be-4d73-94e8-173b1dc7cf3c',
    '4d97b98b-1d4f-4787-a291-c67834d212e7',
    'f1a07417-d97a-45cb-824c-7a7467783830',
    '8e3af657-a8ff-443c-a75c-2fe8c4bcb635',
    '18d7d88d-d35e-4fb5-a5c3-7773c20a72d9',
    'f58310d9-a9f6-439a-9e8d-f62e7b41a168',
  ]);

  for (const rel of contractFiles) {
    const rawBytes = readFileSync(join(root, rel));
    assert.equal(rawBytes[0] === 0xef && rawBytes[1] === 0xbb && rawBytes[2] === 0xbf, false, `${rel} must not have UTF-8 BOM`);
    const text = rawBytes.toString('utf8');
    const parsed = JSON.parse(text);
    assert.ok(parsed && typeof parsed === 'object', `${rel} parses cleanly`);

    // Public-safety leak checks
    assert.doesNotMatch(text, /\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\b/, `${rel} has zero IPv4 addresses`);
    assert.doesNotMatch(text, /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/, `${rel} has zero emails/UPNs`);
    assert.doesNotMatch(text, /[A-Za-z]:\\Users\\|\/Users\/|\/home\//, `${rel} has zero workstation home paths`);
    const guids = text.match(guidRe) || [];
    for (const g of guids) {
      assert.ok(rel.endsWith('runner-assignable-roles.json') && knownPublicRoleGuids.has(g.toLowerCase()), `${rel} must not contain unexpected GUID ${g}`);
    }
  }

  // Verify schemas only use supported Draft 2020-12 keywords and additionalProperties: false on every object
  const checkSchemaNode = (node, path) => {
    if (!node || typeof node !== 'object' || Array.isArray(node)) return;
    for (const k of Object.keys(node)) {
      assert.ok(supportedKeywords.has(k), `Unsupported schema keyword '${k}' at ${path}`);
    }
    if (node.type === 'object') {
      assert.equal(node.additionalProperties, false, `Object schema at ${path} must enforce additionalProperties: false`);
    }
    if (node.$defs) {
      for (const [dk, dv] of Object.entries(node.$defs)) checkSchemaNode(dv, `${path}.$defs.${dk}`);
    }
    if (node.properties) {
      for (const [pk, pv] of Object.entries(node.properties)) checkSchemaNode(pv, `${path}.properties.${pk}`);
    }
    for (const sub of ['items', 'propertyNames', 'not', 'if', 'then', 'else']) {
      if (node[sub]) checkSchemaNode(node[sub], `${path}.${sub}`);
    }
    if (Array.isArray(node.allOf)) {
      node.allOf.forEach((s, idx) => checkSchemaNode(s, `${path}.allOf[${idx}]`));
    }
  };

  const batchSchema = JSON.parse(readFileSync(join(root, 'contracts/benchmark-batch.schema.json'), 'utf8'));
  const approvalSchema = JSON.parse(readFileSync(join(root, 'contracts/approval.schema.json'), 'utf8'));
  checkSchemaNode(batchSchema, 'benchmark-batch.schema.json');
  checkSchemaNode(approvalSchema, 'approval.schema.json');

  const roles = JSON.parse(readFileSync(join(root, 'contracts/runner-assignable-roles.json'), 'utf8'));
  assert.equal(roles.schema, 'avd-runner-assignable-roles/v1');
  assert.deepEqual(roles.abacDimensions, ['assignee', 'roleDefinition', 'scope', 'actions']);
  assert.equal(roles.allowlistedRoles.length, 9);
  assert.equal(roles.deniedRoleIds.length, 3);
  assert.ok(roles.scopeRules.excludedResourceGroupPrefixes.includes('rg-avdbm-guard'));
  assert.ok(roles.actionRules.forbiddenConditionTokens.includes('@Resource[Microsoft.Resources/subscriptions/resourceGroups:name]'));

  const prices = JSON.parse(readFileSync(join(root, 'contracts/runner-retail-prices.snapshot.json'), 'utf8'));
  assert.equal(prices.schema, 'avd-runner-retail-prices/v1');
  assert.equal(prices.currencyCode, 'USD');
  const requiredMeters = [
    'vm:Standard_D4s_v5', 'vm:Standard_D8s_v5', 'vm:Standard_D4as_v6', 'vm:Standard_D8as_v6', 'vm:Standard_NV4ads_V710_v5', 'vm:Standard_NV6ads_A10_v5', 'disk:P10_LRS',
    'vm:Standard_B2s', 'vm:Standard_B2ats_v2', 'vm:Standard_D2s_v5', 'vm:Standard_D2as_v6', 'disk:E10_LRS',
    'aci:vCpuHour', 'aci:MemoryGiBHour',
    'natGateway:Standard', 'natGateway:DataProcessed',
    'privateEndpoint:Standard', 'privateEndpoint:DataProcessed',
    'privateDnsZone:Zone', 'privateDns:Queries',
    'acr:StandardDaily', 'acr:DataTransferGb',
    'automation:JobMinuteOverage',
    'storage:StandardLrsGbMonth', 'storage:BlobWriteOps10k',
    'logAnalytics:PerGB2018',
  ];
  for (const mk of requiredMeters) {
    assert.ok(prices.items.some((i) => i.cloud === 'commercial' && i.meterKey === mk && i.retailPrice > 0), `commercial missing ${mk}`);
    assert.ok(prices.items.some((i) => i.cloud === 'usgov' && i.region === 'usgovvirginia' && i.meterKey === mk && i.retailPrice > 0), `usgov missing ${mk}`);
  }
  const centralUsB2s = prices.items.find((i) => i.cloud === 'commercial' && i.region === 'centralus' && i.meterKey === 'vm:Standard_B2s');
  assert.ok(centralUsB2s, 'commercial centralus vm:Standard_B2s entry must exist');
  assert.equal(centralUsB2s.retailPrice, 0.0499);

  // Schema enum accept/reject + cross-role isolation checks for Dasv6 driver and sidecar SKUs
  const runSchemaObj = JSON.parse(readFileSync(join(root, 'contracts/benchmark-run-v2.schema.json'), 'utf8'));
  const batchSchemaObj = JSON.parse(readFileSync(join(root, 'contracts/benchmark-batch.schema.json'), 'utf8'));
  const runDriverEnum = runSchemaObj.properties.driverTopology.properties.driverVmSku.enum;
  const runSidecarEnum = runSchemaObj.properties.driverTopology.properties.mockSidecarVmSku.enum;
  const batchDriverEnum = batchSchemaObj.$defs.trialParams.properties.driverVmSku.enum;
  const batchSidecarEnum = batchSchemaObj.$defs.trialParams.properties.sidecarVmSku.enum;
  assert.deepEqual([...batchDriverEnum].sort(), [...runDriverEnum].sort());
  assert.ok(runDriverEnum.includes('Standard_D4as_v6') && runDriverEnum.includes('Standard_D8as_v6'));
  assert.ok(!runDriverEnum.includes('Standard_D2as_v6'));
  assert.ok(runSidecarEnum.includes('Standard_D2as_v6') && batchSidecarEnum.includes('Standard_D2as_v6'));
  assert.ok(!runSidecarEnum.includes('Standard_D4as_v6') && !batchSidecarEnum.includes('Standard_D4as_v6'));

  // Regression guard: built-in RBAC Administrator role GUID and unquoted ABAC GuidNotEquals syntax
  const validRbacAdminGuid = 'f58310d9-a9f6-439a-9e8d-f62e7b41a168';
  const invalidRbacAdminGuid = 'f58310d9-a781-492e-8548-55c8020b4f6e';
  const rolesRaw = readFileSync(join(root, 'contracts/runner-assignable-roles.json'), 'utf8');
  const targetBicepRaw = readFileSync(join(root, 'infra/guard/runner-target.bicep'), 'utf8');
  const runnerPsm1Raw = readFileSync(join(root, 'scripts/runner/AvdBenchmarkRunner.psm1'), 'utf8');
  for (const [label, content] of [
    ['contracts/runner-assignable-roles.json', rolesRaw],
    ['infra/guard/runner-target.bicep', targetBicepRaw],
    ['scripts/runner/AvdBenchmarkRunner.psm1', runnerPsm1Raw],
  ]) {
    assert.ok(content.includes(validRbacAdminGuid), `${label} must reference built-in RBAC Admin GUID ${validRbacAdminGuid}`);
    assert.ok(!content.includes(invalidRbacAdminGuid), `${label} must not reference invalid RBAC Admin GUID ${invalidRbacAdminGuid}`);
  }
  assert.ok(
    targetBicepRaw.includes('@Request[Microsoft.Authorization/roleAssignments:PrincipalId] ForAnyOfAllValues:GuidNotEquals {${runnerPrincipalId}}'),
    'runner-target.bicep must use ForAnyOfAllValues:GuidNotEquals for @Request self-assignment guard'
  );
  assert.ok(
    targetBicepRaw.includes('@Resource[Microsoft.Authorization/roleAssignments:PrincipalId] ForAnyOfAllValues:GuidNotEquals {${runnerPrincipalId}}'),
    'runner-target.bicep must use ForAnyOfAllValues:GuidNotEquals for @Resource self-assignment guard'
  );
  assert.ok(
    !targetBicepRaw.includes("GuidEquals \\'${runnerPrincipalId}\\'"),
    'runner-target.bicep must not single-quote GUID literals in ABAC condition'
  );
});

function computeQueueBatchDigestsJs(queueBatchObj) {
  const cleanQueue = structuredClone(queueBatchObj);
  for (const key of ['batchHash', 'batchEstimateDigest', 'approval', 'signature', 'createdAtUtc']) {
    delete cleanQueue[key];
  }
  const batchHash = sha256Hex(canonicalize(cleanQueue));

  const estGroups = (queueBatchObj.orderedGroups || []).map((g) => ({
    groupId: g.groupId,
    deploymentKey: g.deploymentKey,
    region: g.region,
    pricingSource: g.pricingSource,
    groupEstimatedHours: g.groupEstimatedHours,
    deadlineHours: g.deadlineHours,
    plannedCeilingHours: g.plannedCeilingHours,
    estimateUsd: g.estimateUsd,
    runnerMaxUsd: g.runnerMaxUsd,
    approvedCeilingUsd: g.approvedCeilingUsd,
  }));

  const estInput = {
    schema: queueBatchObj.schema,
    batchId: queueBatchObj.batchId,
    targetSandbox: queueBatchObj.targetSandbox,
    executionSurface: queueBatchObj.executionSurface,
    guardBackend: queueBatchObj.guardBackend,
    cloudProfile: queueBatchObj.cloudProfile,
    caps: structuredClone(queueBatchObj.caps),
    orderedGroups: estGroups,
    totalEstimateUsd: queueBatchObj.totalEstimateUsd,
    totalCeilingUsd: queueBatchObj.totalCeilingUsd,
  };
  const batchEstimateDigest = sha256Hex(canonicalize(estInput));
  return { batchHash, batchEstimateDigest };
}

function makeSampleQueueBatch(surface = 'ci-unattended') {
  const isCi = surface === 'ci-unattended';
  const batch = {
    schema: 'sandbox-queue-batch/v1',
    batchId: 'b20261230-190000-ab12',
    targetSandbox: 'contoso-sandbox-01',
    executionSurface: surface,
    guardBackend: isCi ? 'avdbm' : 'avdlz',
    cloudProfile: 'commercial',
    guardTopology: 'two-sub',
    tenantId: '33333333-3333-3333-3333-333333333333',
    guardSubscriptionId: GUARD_SUB,
    targetSubscriptionId: TARGET_SUB,
    runnerCommit: SAMPLE_COMMIT,
    allowedRepoOwners: ['avd-ops'],
    maxSessionHours: isCi ? 4 : 24,
    maxGroups: isCi ? 6 : 50,
    caps: {
      runCapUsd: 10,
      sessionCapUsd: 25,
      monthlyCapUsd: 100,
      settledMonthToDateUsd: 20,
      unbilledLast72hUsd: 5,
      monthlyRemainingUsd: 75,
    },
    orderedGroups: [
      {
        groupId: 'G1',
        items: [
          {
            number: 101,
            source: { repo: 'avd-ops/avd-benchmark', sha: SAMPLE_COMMIT, entrypoint: 'scripts/runner/Invoke-AvdBenchmarkBatch.ps1' },
            codeHashes: {
              sourceRepo: 'avd-ops/avd-benchmark',
              sourceSha: SAMPLE_COMMIT,
              runnerScriptSha256: SAMPLE_SHA256_A,
              entrypointSha256: SAMPLE_SHA256_B,
            },
            estimatedHours: 1.5,
            keep: ['results/summary.json'],
            probeType: 'standard',
          },
        ],
        deploymentKey: 'lab-density-a',
        region: 'eastus2',
        unattended: true,
        sequentialMode: 'auto',
        pricingSource: 'snapshot',
        dependsOnItems: [],
        dependsOnGroups: [],
        groupEstimatedHours: 1.5,
        deadlineHours: 2.33,
        plannedCeilingHours: 4.16,
        estimateUsd: 2.25,
        runnerMaxUsd: isCi ? 0.36 : 0,
        approvedCeilingUsd: isCi ? 6.84 : 6.24,
      },
    ],
    excludedGroups: [],
    totalEstimateUsd: 2.25,
    totalCeilingUsd: isCi ? 6.84 : 6.24,
    batchEstimateDigest: '0'.repeat(64),
    batchHash: '0'.repeat(64),
  };
  if (isCi) {
    batch.containerImageDigest = `mcr.microsoft.com/azure-powershell:17.1.0-ubuntu-24.04@sha256:${SAMPLE_SHA256_A}`;
  }
  return batch;
}

test('Get-RunnerQueueBatchDigests matches JS golden vectors for local and ci-unattended and excludes derived/volatile fields', () => {
  for (const surface of ['ci-unattended', 'local']) {
    const base = makeSampleQueueBatch(surface);
    const mutated = structuredClone(base);
    mutated.batchHash = 'a'.repeat(64);
    mutated.batchEstimateDigest = 'b'.repeat(64);
    mutated.approval = { nonce: 'c'.repeat(64) };
    mutated.signature = 'sig-ignored';
    mutated.createdAtUtc = '2026-12-30T19:00:00Z';

    const jsBase = computeQueueBatchDigestsJs(base);
    const jsMut = computeQueueBatchDigestsJs(mutated);
    assert.equal(jsMut.batchHash, jsBase.batchHash, `${surface}: batchHash invariant under derived/volatile fields`);
    assert.equal(jsMut.batchEstimateDigest, jsBase.batchEstimateDigest, `${surface}: batchEstimateDigest invariant under derived/volatile fields`);
    assert.notEqual(jsBase.batchHash, jsBase.batchEstimateDigest);

    const b64 = Buffer.from(JSON.stringify(mutated), 'utf8').toString('base64');
    const psRes = runPwshJson(`
      $ErrorActionPreference = 'Stop'
      Import-Module './scripts/runner/AvdBenchmarkRunner.psm1' -Force
      $q = Read-RunnerJsonSafe -RawText ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${b64}')))
      $d = Get-RunnerQueueBatchDigests -QueueBatchObject $q
      [ordered]@{
        batchHash = $d.BatchHash
        batchEstimateDigest = $d.BatchEstimateDigest
      } | ConvertTo-Json -Compress
    `);

    assert.equal(psRes.batchHash, jsBase.batchHash, `${surface}: PowerShell BatchHash must equal JS`);
    assert.equal(psRes.batchEstimateDigest, jsBase.batchEstimateDigest, `${surface}: PowerShell BatchEstimateDigest must equal JS`);
  }
});

test('Wave 1b Track A contracts are strict UTF-8 without BOM, LF-only, leak-free, compile all patterns, and enforce additionalProperties: false', () => {
  const supportedKeywords = new Set([
    '$schema', '$id', 'title', 'description', 'default', '$comment',
    'type', 'const', 'enum', 'required', 'properties', 'propertyNames',
    'items', 'uniqueItems', 'minItems', 'maxItems', 'maxProperties',
    'minLength', 'maxLength', 'minimum', 'exclusiveMinimum', 'maximum',
    'pattern', 'format', 'additionalProperties', 'not', '$defs', '$ref',
    'allOf', 'if', 'then', 'else',
  ]);

  const wave1bContracts = [
    'contracts/sandbox-run.schema.json',
    'contracts/sandbox-queue-batch.schema.json',
    'contracts/closeout-manifest.schema.json',
    'contracts/approval.schema.json',
  ];

  const guidRe = /[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/g;

  const checkSchemaNode = (node, path) => {
    if (!node || typeof node !== 'object' || Array.isArray(node)) return;
    for (const k of Object.keys(node)) {
      assert.ok(supportedKeywords.has(k), `Unsupported schema keyword '${k}' at ${path}`);
    }
    if (node.type === 'object') {
      assert.equal(node.additionalProperties, false, `Object schema at ${path} must enforce additionalProperties: false`);
    }
    if (typeof node.pattern === 'string') {
      assert.doesNotThrow(() => new RegExp(node.pattern), `Pattern at ${path} must compile as valid JS RegExp`);
    }
    if (node.$defs) {
      for (const [dk, dv] of Object.entries(node.$defs)) checkSchemaNode(dv, `${path}.$defs.${dk}`);
    }
    if (node.properties) {
      for (const [pk, pv] of Object.entries(node.properties)) checkSchemaNode(pv, `${path}.properties.${pk}`);
    }
    for (const sub of ['items', 'propertyNames', 'not', 'if', 'then', 'else']) {
      if (node[sub]) checkSchemaNode(node[sub], `${path}.${sub}`);
    }
    if (Array.isArray(node.allOf)) {
      node.allOf.forEach((s, idx) => checkSchemaNode(s, `${path}.allOf[${idx}]`));
    }
  };

  for (const rel of wave1bContracts) {
    const rawBytes = readFileSync(join(root, rel));
    assert.equal(rawBytes[0] === 0xef && rawBytes[1] === 0xbb && rawBytes[2] === 0xbf, false, `${rel} must not have UTF-8 BOM`);
    assert.equal(rawBytes.includes(0x0d), false, `${rel} must use strictly LF line endings`);
    const text = rawBytes.toString('utf8');
    const parsed = JSON.parse(text);
    assert.equal(parsed.$schema, 'https://json-schema.org/draft/2020-12/schema', `${rel} must declare Draft 2020-12`);
    assert.equal(parsed.type, 'object', `${rel} root type must be object`);
    assert.doesNotMatch(text, /\b(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\b/, `${rel} has zero IPv4 addresses`);
    assert.doesNotMatch(text, /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/, `${rel} has zero emails/UPNs`);
    assert.doesNotMatch(text, /[A-Za-z]:\\Users\\|\/Users\/|\/home\//, `${rel} has zero workstation home paths`);
    assert.deepEqual(text.match(guidRe) || [], [], `${rel} must not contain GUIDs`);
    checkSchemaNode(parsed, rel);
  }

  const approvalSchema = JSON.parse(readFileSync(join(root, 'contracts/approval.schema.json'), 'utf8'));
  assert.deepEqual(approvalSchema.properties.manifestSchema.enum, ['benchmark-batch/v1', 'sandbox-queue-batch/v1']);
  assert.ok(approvalSchema.$defs && approvalSchema.$defs.batchClaim, 'approval.schema.json must define $defs.batchClaim');
  assert.equal(approvalSchema.$defs.batchClaim.properties.schema.const, 'avd-batch-claim/v1');
  const batchIdRe = new RegExp(approvalSchema.properties.batchId.pattern);
  assert.ok(batchIdRe.test('b20261226-0900'), 'Wave 1 batchId pattern preserved');
  assert.ok(batchIdRe.test('b20261230-190000-ab12'), 'Wave 1b batchId pattern accepted');
  const consumedRe = new RegExp(approvalSchema.properties.consumedByGroupId.pattern);
  assert.ok(consumedRe.test('grp-01'), 'Wave 1 consumedByGroupId pattern preserved');
  assert.ok(consumedRe.test('G12'), 'Wave 1b consumedByGroupId pattern accepted');
});
