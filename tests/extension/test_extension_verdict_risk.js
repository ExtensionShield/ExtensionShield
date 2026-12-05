const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const repoRoot = path.resolve(__dirname, '..', '..');

const fixtures = require('../fixtures/consumer_verdicts.json');

async function scanInBackground(payload, installedVersion) {
  let listener;
  let cache;
  const context = vm.createContext({
    console: { log() {} },
    fetch: async () => ({ ok: true, json: async () => structuredClone(payload) }),
    chrome: {
      runtime: { onMessage: { addListener(fn) { listener = fn; } } },
      management: { onInstalled: { addListener() {} }, onUninstalled: { addListener() {} } },
      storage: { local: { async set(records) { cache = records; }, async get() { return cache; } } },
    },
  });
  const extensionRoot = path.join(repoRoot, 'packages/extension/src');
  context.importScripts = (...files) => {
    for (const file of files) vm.runInContext(fs.readFileSync(path.join(extensionRoot, file), 'utf8'), context);
  };
  vm.runInContext(fs.readFileSync(path.join(extensionRoot, 'background.js'), 'utf8'), context);
  const result = await new Promise((reply) => listener({ action: 'scanExtension', extensionId: payload.extension_id }, {}, reply));
  const replay = await new Promise((reply) => listener({
    action: 'getScanResult', extensionId: payload.extension_id, installedVersion,
  }, {}, reply));
  return {
    result: JSON.parse(JSON.stringify(result)),
    cached: JSON.parse(JSON.stringify(cache))['es_scan_2_' + payload.extension_id],
    versionCaveat: replay?.versionCaveat,
  };
}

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
