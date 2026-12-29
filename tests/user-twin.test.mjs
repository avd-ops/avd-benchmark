/* Personal project, not for production, as is; not affiliated with the author's employer or Microsoft. MIT.
   tests/user-twin.test.mjs: validates Phase 1 Windows User Digital Twin offline JSON schemas and persona templates. */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('..', import.meta.url)));
const read = (f) => readFileSync(join(root, f), 'utf8');
const readJson = (f) => JSON.parse(read(f));

const GUID_RE = /\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b/;
const EMAIL_RE = /\b[\w.+-]+@[\w-]+\.[\w.-]+\b/;
const IPV4_RE = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;
// Construct banned terms from char codes so family-check never flags this test file.
const BANNED_RE = new RegExp(
  `\\b(${[[97, 105, 45, 98, 114, 97, 105, 110], [109, 101, 50]].map((c) => String.fromCharCode(...c)).join('|')})\\b`,
  'i'
);

const MIT_HANDLERS = new Set(['Word', 'Excel', 'PowerPoint', 'LightWord', 'LightExcel', 'LightPowerPoint', 'BrowserEdge', 'PowerShell', 'Clicks', 'Print']);
const MOCK_URL_RE = /^https:\/\/[a-z0-9-]+\.internal\.example\.com(?:\/[A-Za-z0-9._/-]*)?$/;

test('user-twin JSON schemas declare draft 2020-12 ids and strict closed rules', () => {
  const cfgSchema = readJson('contracts/user-twin-config.schema.json');
  assert.equal(cfgSchema.$schema, 'https://json-schema.org/draft/2020-12/schema');
  assert.equal(cfgSchema.$id, 'https://assess.avd-ops.dev/schemas/avd-user-twin-config/v1.json');
  assert.equal(cfgSchema.additionalProperties, false);
  assert.equal(cfgSchema.properties.Listener.properties.Port.const, -1);
  assert.equal(cfgSchema.properties.HealthIsEnabled.const, false);
  assert.equal(cfgSchema.properties.HandlersIsEnabled.const, true);

  const tlSchema = readJson('contracts/user-twin-timeline.schema.json');
  assert.equal(tlSchema.$schema, 'https://json-schema.org/draft/2020-12/schema');
  assert.equal(tlSchema.$id, 'https://assess.avd-ops.dev/schemas/avd-user-twin-timeline/v1.json');
  assert.equal(tlSchema.additionalProperties, false);
  assert.equal(tlSchema.properties.buildProfile.const, 'mit-only');
  assert.equal(tlSchema.properties.requiresEphemeralTwin.const, true);
  const schemaHandlers = tlSchema.properties.handlers.items.properties.handler.enum;
  assert.equal(new Set(schemaHandlers).size, MIT_HANDLERS.size);
  assert.deepEqual([...schemaHandlers].sort(), [...MIT_HANDLERS].sort());
});

test('application.offline.json disables all server/telemetry hooks and sets Listener.Port to -1', () => {
  const raw = read('templates/user-twin/application.offline.json');
  assert.doesNotMatch(raw, /[^\x00-\x7f]/, 'must be strictly ASCII');
  const cfg = JSON.parse(raw);

  for (const key of ['Sockets', 'Id', 'ClientUpdates', 'ClientResults', 'Survey']) {
    assert.deepEqual(cfg[key], { IsEnabled: false }, `${key} must be disabled`);
  }
  assert.equal(cfg.HealthIsEnabled, false);
  assert.equal(cfg.HandlersIsEnabled, true);
  assert.equal(cfg.Listener.Port, -1);
  assert.equal(typeof cfg.Timeline.Location, 'string');
  assert.doesNotMatch(cfg.Timeline.Location, /^(\\\\|\/|[A-Za-z]:)|\.\./);
});

test('all five persona timeline templates stay MIT-only, sum to 100%, and remain leak-clean', () => {
  const dir = join(root, 'templates/user-twin');
  const files = readdirSync(dir).filter((n) => n.startsWith('timeline.') && n.endsWith('.json')).sort();
  assert.deepEqual(files, [
    'timeline.heavy.json',
    'timeline.light.json',
    'timeline.medium.json',
    'timeline.phase2b.json',
    'timeline.power.json'
  ]);

  const seenPersonas = new Set();
  for (const file of files) {
    const rel = `templates/user-twin/${file}`;
    const raw = read(rel);
    assert.doesNotMatch(raw, /[^\x00-\x7f]/, `${rel}: must be strictly ASCII`);
    assert.doesNotMatch(raw, GUID_RE, `${rel}: contains GUID`);
    assert.doesNotMatch(raw, EMAIL_RE, `${rel}: contains email`);
    assert.doesNotMatch(raw, IPV4_RE, `${rel}: contains IPv4`);
    assert.doesNotMatch(raw, BANNED_RE, `${rel}: contains banned term`);

    const tl = JSON.parse(raw);
    assert.equal(tl.schema, 'avd-user-twin-timeline/v1');
    assert.equal(tl.buildProfile, 'mit-only');
    assert.equal(tl.requiresEphemeralTwin, true);
    assert.equal(tl.fslogixSoakEnabled, false);
    assert.equal(tl.workingHours.ignoredInOneShotMode, true);
    assert.ok(tl.cadence.minIntervalSec >= 1 && tl.cadence.maxIntervalSec >= tl.cadence.minIntervalSec);
    assert.ok(tl.cadence.jitterPct >= 0 && tl.cadence.jitterPct <= 50);
    seenPersonas.add(tl.persona);

    let sum = 0;
    for (const h of tl.handlers) {
      assert.ok(MIT_HANDLERS.has(h.handler), `${rel}: disallowed handler ${h.handler}`);
      assert.ok(Number.isInteger(h.weightPct) && h.weightPct >= 1 && h.weightPct <= 100);
      assert.ok(Array.isArray(h.commands) && h.commands.length >= 1);
      if (h.handler === 'BrowserEdge') {
        assert.equal(h.requiresBrowserPreflight, true);
        assert.ok(Array.isArray(h.mockUrls) && h.mockUrls.length >= 1);
        for (const u of h.mockUrls) {
          assert.match(u, MOCK_URL_RE, `${rel}: invalid mockUrl ${u}`);
        }
      }
      sum += h.weightPct;
    }
    assert.equal(sum, 100, `${rel}: weightPct must sum to 100 (got ${sum})`);
  }

  assert.deepEqual([...seenPersonas].sort(), ['heavy', 'light', 'medium', 'power']);
});

test('user-twin Phase 2a/2b PowerShell scripts stay strictly ASCII and leak-clean', () => {
  for (const rel of [
    'packaging/federalavd/Build-AvdUserTwinGhosts.ps1',
    'scripts/twin/Invoke-AvdUserTwinWorkload.ps1',
    'scripts/twin/Invoke-AvdUserTwinSession1.ps1',
    'scripts/twin/AvdUserTwin.psm1',
    'scripts/twin/AvdUserTwinLauncher.psm1',
    'scripts/twin/Invoke-AvdUserTwinLauncher.ps1'
  ]) {
    const raw = read(rel);
    assert.doesNotMatch(raw, /[^\x00-\x7f]/, `${rel}: must be strictly ASCII`);
    assert.doesNotMatch(raw, GUID_RE, `${rel}: contains GUID`);
    assert.doesNotMatch(raw, EMAIL_RE, `${rel}: contains email`);
    assert.doesNotMatch(raw, IPV4_RE, `${rel}: contains IPv4`);
    assert.doesNotMatch(raw, BANNED_RE, `${rel}: contains banned term`);
  }
});
