const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const repoRoot = path.resolve(__dirname, '..', '..');

const fixtures = require('../fixtures/consumer_verdicts.json');

async function scanInBackground(payload, installedVersion) {
  let listener;
  const legacyKey = 'es_scan_' + payload.extension_id;
  const cache = { [legacyKey]: { score: 99, decision: { verdict: 'ALLOW' }, coverage: {} } };
  const requests = [];
  const context = vm.createContext({
    console: { log() {} },
    fetch: async (url, options) => {
      requests.push({ url, method: options?.method ?? 'GET' });
      return { ok: true, json: async () => structuredClone(payload) };
    },
    chrome: {
      runtime: { onMessage: { addListener(fn) { listener = fn; } } },
      management: { onInstalled: { addListener() {} }, onUninstalled: { addListener() {} } },
      storage: { local: { async set(records) { Object.assign(cache, records); }, async get() { return cache; } } },
    },
  });
  const extensionRoot = path.join(repoRoot, 'packages/extension/src');
  context.importScripts = (...files) => {
    for (const file of files) vm.runInContext(fs.readFileSync(path.join(extensionRoot, file), 'utf8'), context);
  };
  vm.runInContext(fs.readFileSync(path.join(extensionRoot, 'background.js'), 'utf8'), context);
  const previous = await new Promise((reply) => listener({
    action: 'getScanResult', extensionId: payload.extension_id, installedVersion,
  }, {}, reply));
  assert.equal(previous, null);
  assert.deepEqual(requests, []);
  const result = await new Promise((reply) => listener({ action: 'scanExtension', extensionId: payload.extension_id }, {}, reply));
  const replay = await new Promise((reply) => listener({
    action: 'getScanResult', extensionId: payload.extension_id, installedVersion,
  }, {}, reply));
  assert.deepEqual(requests, [{
    url: 'https://extensionshield.com/api/scan/results/' + payload.extension_id,
    method: 'GET',
  }]);
  return {
    result: JSON.parse(JSON.stringify(result)),
    cached: JSON.parse(JSON.stringify(cache))['es_scan_2_' + payload.extension_id],
    versionCaveat: replay?.versionCaveat,
  };
}

test('incomplete replay keeps the verdict and hides a stale numeric score', async () => {
  const payload = {
    extension_id: 'a'.repeat(32),
    manifest: { version: '1.0.0' },
    overall_security_score: 98,
    scoring_v2: { overall_score: null },
    governance_bundle: { decision: { final_verdict: 'NEEDS_REVIEW', replay_status: 'incomplete' } },
  };
  const { result, cached } = await scanInBackground(payload, '2.0.0');
  assert.deepEqual(result, cached);
  assert.equal(result.score, null);
  assert.equal(result.decision.verdict, 'NEEDS_REVIEW');
  assert.equal(result.coverage.incomplete, true);
});

for (const { id, payload, expected, coverage, installedVersion } of fixtures) {
  test(`background preserves the public decision and coverage for ${id}`, async () => {
    const { result, cached, versionCaveat } = await scanInBackground(payload, installedVersion);
    assert.deepEqual(result, cached);
    assert.equal(result.score, expected.score);
    assert.equal(result.decision?.verdict ?? null, expected.verdict);
    assert.equal(result.decision?.authority ?? null, expected.authority);
    assert.deepEqual(result.decision?.reasons ?? [], expected.reasons);
    assert.equal(result.scannedVersion, payload.manifest.version);
    if (coverage) assert.equal(result.coverage.level, coverage);
    if (installedVersion) {
      assert.equal(versionCaveat, `Scan for version ${payload.manifest.version}. Installed version is ${installedVersion}.`);
    } else {
      assert.equal(versionCaveat, null);
    }
    assert.ok(!JSON.stringify(cached).includes('Synthetic private organization reason'));
  });
}
