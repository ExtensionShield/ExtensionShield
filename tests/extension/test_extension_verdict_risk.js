const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const repoRoot = path.resolve(__dirname, '..', '..');
const extensionRoot = path.join(repoRoot, 'packages/extension/src');
const { JSDOM } = require(path.join(repoRoot, 'frontend/node_modules/jsdom'));

const fixtures = require('../fixtures/consumer_verdicts.json');

const ID = 'a'.repeat(32);
const RECORD_KEY = 'es_scan_3_' + ID;

function readSource(file) {
  return fs.readFileSync(path.join(extensionRoot, file), 'utf8');
}

function assessmentsOf(security, privacy, governance) {
  return [
    { dimension: 'security', ...security },
    { dimension: 'privacy', ...privacy },
    { dimension: 'governance', ...governance },
  ];
}

/* ── Service worker ── */

async function scanInBackground(payload, installedVersion) {
  let listener;
  const store = {
    // Records written by earlier popup versions carry a score and no projection.
    ['es_scan_' + payload.extension_id]: { state: 'ok', score: 99, riskLevel: 'LOW' },
    ['es_scan_2_' + payload.extension_id]: { score: 99, decision: { verdict: 'ALLOW' }, coverage: {} },
  };
  const requests = [];
  const noop = { addListener() {} };
  const context = vm.createContext({
    console: { log() {} },
    setTimeout,
    fetch: async (url, options) => {
      requests.push({ url, method: options?.method ?? 'GET' });
      return { ok: true, status: 200, json: async () => structuredClone(payload) };
    },
    chrome: {
      runtime: {
        id: 'self',
        onMessage: { addListener(fn) { listener = fn; } },
        onInstalled: noop,
        async getPlatformInfo() { return {}; },
      },
      permissions: { async contains() { return false; }, onAdded: noop },
      management: { onInstalled: noop, onUninstalled: noop },
      action: { async setBadgeText() {}, async setBadgeBackgroundColor() {} },
      storage: { local: {
        async set(records) { Object.assign(store, structuredClone(records)); },
        async get() { return structuredClone(store); },
      } },
    },
  });
  context.importScripts = (...files) => {
    for (const file of files) vm.runInContext(readSource(file), context);
  };
  vm.runInContext(readSource('background.js'), context);
  const ask = (msg) => new Promise((reply) => listener(msg, {}, reply));

  const previous = await ask({ action: 'getScanResult', extensionId: payload.extension_id, installedVersion });
  assert.equal(previous, null, 'records from earlier popup versions are never reused');
  assert.deepEqual(requests, []);

  await ask({ action: 'scanExtension', extensionId: payload.extension_id });
  const replay = await ask({ action: 'getScanResult', extensionId: payload.extension_id, installedVersion });
  assert.deepEqual(requests, [{
    url: 'https://extensionshield.com/api/scan/results/' + payload.extension_id,
    method: 'GET',
  }]);
  const record = JSON.parse(JSON.stringify(store['es_scan_3_' + payload.extension_id]));
  return { record, projection: record.projection, versionCaveat: replay?.versionCaveat ?? null };
}

for (const { id, payload, expected, coverage, installedVersion } of fixtures) {
  test(`service worker stores the public decision, never a score, for ${id}`, async () => {
    const { record, projection, versionCaveat } = await scanInBackground(payload, installedVersion);
    assert.equal(record.state, 'ok');
    assert.equal(projection.decision?.verdict ?? null, expected.verdict);
    assert.equal(projection.decision?.authority ?? null, expected.authority);
    assert.deepEqual(projection.decision?.reasons ?? [], expected.reasons);
    assert.equal(projection.scannedVersion, payload.manifest.version);
    if (coverage) assert.equal(projection.coverage.level, coverage);
    if (installedVersion) {
      assert.equal(versionCaveat, `Scan for version ${payload.manifest.version}. Installed version is ${installedVersion}.`);
    } else {
      assert.equal(versionCaveat, null);
    }
    assert.doesNotMatch(Object.keys(record).concat(Object.keys(projection)).join(), /score|risk/i);
    assert.ok(!JSON.stringify(record).includes('Synthetic private organization reason'));
  });
}

test('service worker stores the served assessments with the decision', async () => {
  const assessments = assessmentsOf(
    { level: 'none', coverage: 'complete' },
    { level: 'note', coverage: 'complete' },
    { level: 'concern', coverage: 'partial' },
  );
  const { projection } = await scanInBackground({
    extension_id: ID,
    manifest: { version: '1.0.0' },
    assessments,
    governance_bundle: { decision: { final_verdict: 'NEEDS_REVIEW', final_authority: 'decision_table' } },
  });
  assert.deepEqual(projection.assessments, {
    security: { level: 'none', coverage: 'complete' },
    privacy: { level: 'note', coverage: 'complete' },
    governance: { level: 'concern', coverage: 'partial' },
  });
});

test('assessments are dropped when incomplete, invalid or under organization authority', async () => {
  const valid = assessmentsOf(
    { level: 'none', coverage: 'complete' },
    { level: 'none', coverage: 'complete' },
    { level: 'none', coverage: 'complete' },
  );
  const cases = [
    { assessments: valid.slice(0, 2) },
    { assessments: [...valid.slice(0, 2), { dimension: 'governance', level: 'severe', coverage: 'complete' }] },
    { assessments: [...valid, valid[0]] },
    { assessments: valid, governance_bundle: { decision: { final_verdict: 'BLOCK', final_authority: 'org_block' } } },
  ];
  for (const extra of cases) {
    const { projection } = await scanInBackground({
      extension_id: ID,
      manifest: { version: '1.0.0' },
      governance_bundle: { decision: { final_verdict: 'ALLOW', final_authority: 'decision_table' } },
      ...extra,
    });
    assert.equal(projection.assessments, null);
  }
});

/* ── Popup ── */

async function openPopup({ batch, cached = {}, records = {}, extensions } = {}) {
  const exts = extensions ?? [{ id: ID, name: 'Fixture', version: '1.0.0', enabled: true, type: 'extension' }];
  const html = readSource('popup.html').replace(/<script[^>]*><\/script>/g, '');
  const dom = new JSDOM(html, { runScripts: 'outside-only', url: 'https://popup.test/popup.html' });
  const { window } = dom;
  const store = { ...records };
  for (const [id, row] of Object.entries(cached)) {
    const ext = exts.find((e) => e.id === id);
    store['es:3:' + id + ':' + ext.version] = { t: Date.now(), d: row };
  }
  const requests = [];
  const messages = [];
  const changeListeners = [];
  window.fetch = async (url, options) => {
    requests.push({ url, options });
    return batch(url, options);
  };
  window.chrome = {
    runtime: {
      id: 'self',
      getManifest: () => ({ version: '1.2.0' }),
      sendMessage(msg, cb) { messages.push(msg); cb({ queued: 0 }); },
    },
    permissions: { contains(_q, cb) { cb(true); }, request(_q, cb) { cb(true); } },
    management: { getAll(cb) { cb(exts); } },
    storage: {
      onChanged: { addListener(fn) { changeListeners.push(fn); } },
      local: {
        get(keys, cb) {
          const out = {};
          for (const k of [].concat(keys)) if (k in store) out[k] = structuredClone(store[k]);
          cb(out);
        },
        set(entries) { Object.assign(store, structuredClone(entries)); },
        remove(keys, cb) { for (const k of [].concat(keys)) delete store[k]; cb?.(); },
      },
    },
  };
  window.eval(readSource('scan-decision.js'));
  window.eval(readSource('popup.js'));
  const settle = () => new Promise((resolve) => setTimeout(resolve, 30));
  await settle();
  const rows = () => [...window.document.querySelectorAll('#rows .ext-row')].map((node) => ({
    id: node.getAttribute('data-id'),
    pill: node.querySelector('.risk-pill'),
    signals: node.querySelector('.signals'),
    text: node.textContent,
  }));
  return { window, rows, requests, messages, store, settle, changeListeners };
}

function batchOk(payloads) {
  return () => ({ ok: true, status: 200, json: async () => structuredClone(payloads) });
}

const ALLOW_WITH_ASSESSMENTS = {
  manifest: { version: '1.0.0' },
  scoring_v2: { overall_score: 12, risk_level: 'HIGH', security_score: 5 },
  overall_security_score: 12,
  assessments: assessmentsOf(
    { level: 'none', coverage: 'complete' },
    { level: 'note', coverage: 'complete' },
    { level: 'concern', coverage: 'complete' },
  ),
  governance_bundle: { decision: { final_verdict: 'ALLOW', final_authority: 'decision_table' } },
};

test('popup shows the verdict and the assessments, and no score', async () => {
  const { rows, window } = await openPopup({ batch: batchOk({ [ID]: ALLOW_WITH_ASSESSMENTS }) });
  const [row] = rows();
  assert.equal(row.pill.textContent, 'Allowed');
  assert.ok(row.pill.classList.contains('r-safe'));
  assert.equal(row.signals.title, 'Security: Nothing found · Privacy: Note · Governance: Concern');
  assert.deepEqual([...row.signals.children].map((s) => s.className), ['signal sig-ok', 'signal sig-ok', 'signal sig-warn']);
  assert.doesNotMatch(window.document.body.innerHTML, /\/100|\bscore\b|Not safe/i);
});

test('an allowed extension never falls back to a score-based risk label', async () => {
  const payload = { ...ALLOW_WITH_ASSESSMENTS };
  delete payload.assessments;
  const [row] = (await openPopup({ batch: batchOk({ [ID]: payload }) })).rows();
  assert.equal(row.pill.textContent, 'Allowed');
  assert.equal(row.signals.title, 'Security: Unavailable · Privacy: Unavailable · Governance: Unavailable');
});

test('an extension without a public verdict shows No verdict, whatever its score', async () => {
  const payload = { manifest: { version: '1.0.0' }, scoring_v2: { overall_score: 95, risk_level: 'LOW' } };
  const { rows, window } = await openPopup({ batch: batchOk({ [ID]: payload }) });
  const [row] = rows();
  assert.equal(row.pill.textContent, 'No verdict');
  assert.ok(row.pill.classList.contains('r-unk'));
  assert.equal(window.document.getElementById('cntUnk').textContent, '1');
  assert.equal(window.document.getElementById('cntSafe').textContent, '0');
});

test('organization authority is never shown as the public verdict', async () => {
  const payload = {
    manifest: { version: '1.0.0' },
    assessments: ALLOW_WITH_ASSESSMENTS.assessments,
    governance_bundle: { decision: { final_verdict: 'BLOCK', final_authority: 'org_block' } },
  };
  const [row] = (await openPopup({ batch: batchOk({ [ID]: payload }) })).rows();
  assert.equal(row.pill.textContent, 'No verdict');
  assert.match(row.signals.title, /Security: Unavailable/);
});

test('a scan of another version is neutral and says so', async () => {
  const payload = { ...ALLOW_WITH_ASSESSMENTS, manifest: { version: '0.9.0' } };
  const { rows, window } = await openPopup({ batch: batchOk({ [ID]: payload }) });
  const [row] = rows();
  assert.equal(row.pill.textContent, 'Allowed');
  assert.ok(row.pill.classList.contains('r-unk'));
  assert.match(row.pill.title, /Scan for version 0\.9\.0\. Installed version is 1\.0\.0\./);
  assert.equal(window.document.getElementById('cntSafe').textContent, '0');
});

test('rows sort by verdict, not score', async () => {
  const ids = ['b', 'c', 'd', 'e'].map((c) => c.repeat(32));
  const extensions = ids.map((id, i) => ({ id, name: 'Ext ' + i, version: '1.0.0', enabled: true, type: 'extension' }));
  const verdict = (v, score) => ({
    manifest: { version: '1.0.0' },
    scoring_v2: { overall_score: score },
    governance_bundle: { decision: { final_verdict: v } },
  });
  const payloads = {
    [ids[0]]: verdict('ALLOW', 10),
    [ids[1]]: verdict('NEEDS_REVIEW', 99),
    [ids[2]]: { manifest: { version: '1.0.0' }, scoring_v2: { overall_score: 1 } },
    [ids[3]]: verdict('BLOCK', 90),
  };
  const { rows } = await openPopup({ batch: batchOk(payloads), extensions });
  assert.deepEqual(rows().map((r) => r.pill.textContent), ['Blocked', 'Review', 'No verdict', 'Allowed']);
});

function cachedRow(verdict) {
  return {
    id: ID, name: 'Fixture', version: '1.0.0', scannedVersion: '1.0.0', status: 'ok',
    decision: { verdict, authority: 'decision_table', reasons: [] }, coverage: { level: 'full', reasons: [] },
    assessments: null, signals: {}, findings: 0, url: 'https://extensionshield.com/scan/results/' + ID,
  };
}

test('a cached Allowed is re-checked and replaced by the current verdict', async () => {
  const payload = { manifest: { version: '1.0.0' }, governance_bundle: { decision: { final_verdict: 'NEEDS_REVIEW' } } };
  const { rows, requests, store } = await openPopup({ cached: { [ID]: cachedRow('ALLOW') }, batch: batchOk({ [ID]: payload }) });
  assert.equal(rows()[0].pill.textContent, 'Review');
  assert.equal(requests[0].options.cache, 'no-store');
  assert.equal(store['es:3:' + ID + ':1.0.0'].d.decision.verdict, 'NEEDS_REVIEW');
});

test('a cached Allowed that cannot be re-checked is shown as unconfirmed, not Allowed', async () => {
  const { rows } = await openPopup({ cached: { [ID]: cachedRow('ALLOW') }, batch: () => { throw new Error('offline'); } });
  const [row] = rows();
  assert.equal(row.pill.textContent, 'Allowed · Unconfirmed');
  assert.ok(row.pill.classList.contains('r-unk'));
});

test('a cached Review stays visible when the service is unreachable', async () => {
  const { rows } = await openPopup({ cached: { [ID]: cachedRow('NEEDS_REVIEW') }, batch: () => { throw new Error('offline'); } });
  assert.equal(rows()[0].pill.textContent, 'Review');
});

test('cache entries from earlier popup versions are ignored', async () => {
  const { rows, requests } = await openPopup({
    records: { ['es:' + ID + ':1.0.0']: { t: Date.now(), d: { ...cachedRow('ALLOW'), score: 98, riskLevel: 'LOW' } } },
    batch: () => { throw new Error('offline'); },
  });
  assert.equal(requests.length, 1);
  assert.equal(rows()[0].pill.textContent, 'Unavailable');
});

test('the popup renders a service worker record from its decision projection', async () => {
  const notFound = { [ID]: { _st: 'not_found' } };
  const { rows, settle, changeListeners, messages } = await openPopup({ batch: batchOk(notFound) });
  assert.deepEqual(JSON.parse(JSON.stringify(messages.at(-1))), { action: 'queueScans', extensionIds: [ID] });
  const projection = {
    decision: { verdict: 'BLOCK', authority: 'decision_table', reasons: [] },
    coverage: { level: 'full', reasons: [], incomplete: false },
    scannedVersion: '1.0.0',
    findings: 3,
    assessments: {
      security: { level: 'violation', coverage: 'complete' },
      privacy: { level: 'none', coverage: 'partial' },
      governance: { level: 'none', coverage: 'none' },
    },
  };
  for (const fn of changeListeners) fn({ [RECORD_KEY]: { newValue: { state: 'ok', name: 'Fixture', projection } } }, 'local');
  await settle();
  const [row] = rows();
  assert.equal(row.pill.textContent, 'Blocked');
  assert.equal(row.signals.title, 'Security: Violation · Privacy: Partly analyzed · Governance: Not analyzed');
});
