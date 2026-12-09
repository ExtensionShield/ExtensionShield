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

async function openPopup(cachedVerdict, fetchResponse) {
  const extension = { id: 'a'.repeat(32), name: 'Fixture', version: '1.0.0', enabled: true };
  const rendered = [];
  const writes = [];
  const requests = [];
  const rows = {
    set innerHTML(value) { rendered.length = 0; },
    appendChild(row) { rendered.push(row.innerHTML); },
    querySelectorAll() { return []; },
  };
  const elements = { rows, status: {}, statusText: {}, errorBar: {} };
  const context = vm.createContext({
    AbortSignal,
    setTimeout(callback) { queueMicrotask(callback); },
    fetch: async (url, options) => {
      requests.push({ url, options });
      return fetchResponse();
    },
    document: {
      getElementById(id) { return elements[id] ?? null; },
      querySelector() { return null; },
      createElement() {
        return {
          classList: { add() {} },
          setAttribute() {},
          get innerHTML() { return this.html ?? this.textContent; },
          set innerHTML(value) { this.html = value; },
        };
      },
      documentElement: { classList: { toggle() {} } },
      body: { classList: { toggle() {} } },
    },
    chrome: {
      permissions: { contains(_query, callback) { callback(true); } },
      runtime: { sendMessage(_message, callback) { callback([extension]); } },
      storage: { local: {
        get([key], callback) {
          const cached = {
            t: Date.now(),
            d: {
              id: extension.id, name: extension.name, version: extension.version,
              scannedVersion: extension.version, status: 'ok', score: 98,
              decision: { verdict: cachedVerdict }, coverage: { level: 'full' },
            },
          };
          callback(key.startsWith('es:2:') ? { [key]: cached } : {});
        },
        set(entries) { writes.push(...Object.values(entries)); },
      } },
    },
  });
  for (const file of ['scan-decision.js', 'popup.js']) {
    const source = fs.readFileSync(path.join(repoRoot, 'packages/extension/src', file), 'utf8');
    vm.runInContext(source, context);
  }
  await new Promise((resolve) => setImmediate(resolve));
  return { row: rendered[0], requests, writes };
}

test('popup verifies a cached Allow and replaces it with the API verdict', async () => {
  const { row, requests, writes } = await openPopup('ALLOW', () => ({
    ok: true,
    json: async () => ({
      manifest: { version: '1.0.0' },
      governance_bundle: { decision: { final_verdict: 'NEEDS_REVIEW' } },
    }),
  }));
  assert.match(row, /r-med">NEEDS REVIEW/);
  assert.equal(requests.length, 1);
  assert.equal(requests[0].options.cache, 'no-store');
  assert.equal(writes[0].d.decision.verdict, 'NEEDS_REVIEW');
});

test('popup shows an unconfirmed, neutral badge when the API is unreachable', async () => {
  const { row, requests, writes } = await openPopup('ALLOW', () => { throw new Error('offline'); });
  assert.match(row, /r-unk">ALLOW · Unconfirmed/);
  assert.doesNotMatch(row, /r-safe|Score 98/);
  assert.equal(requests.length, 1);
  assert.equal(writes.length, 0);
});

test('popup shows no current verdict for a cached Allow whose report disappeared', async () => {
  const { row, requests } = await openPopup('ALLOW', () => ({ ok: false, status: 404 }));
  assert.match(row, /r-unk">Decision unavailable/);
  assert.equal(requests.length, 1);
});

for (const [verdict, label] of [['BLOCK', 'BLOCK'], ['NEEDS_REVIEW', 'NEEDS REVIEW']]) {
  test(`popup still displays a cached ${label} immediately`, async () => {
    const { row, requests } = await openPopup(verdict, () => { throw new Error('unexpected fetch'); });
    assert.match(row, new RegExp(`">${label}<`));
    assert.equal(requests.length, 0);
  });
}
