const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const repoRoot = path.resolve(__dirname, '..', '..');
const extensionRoot = path.join(repoRoot, 'packages/extension/src');
const { JSDOM } = require('jsdom');

const fixtures = require('../fixtures/consumer_verdicts.json');

const ID = 'a'.repeat(32);
const RECORD_KEY = 'es_scan_3_' + ID;
const SIGN_IN = 'https://extensionshield.com/auth/sign-in?next=%2Fscan';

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

// The real one would keep the tests waiting for its timer.
const NO_TIMEOUT = { timeout: () => undefined };

function startWorker({ fetch, store = {}, installed = [], timed = false, openPopup, onPermission = () => {} }) {
  let listener;
  const badge = {};
  const noop = { addListener() {} };
  const context = vm.createContext({
    console: { log() {} },
    // Waits are skipped: each check of the clock is one hour later. With `timed`, the clock moves by each wait.
    setTimeout: (fn, ms) => { if (timed) context.clock += ms; setTimeout(fn, 0); },
    Date: class extends Date { static now() { return timed ? context.clock : (context.clock += 3600e3); } },
    clock: Date.now(),
    fetch, AbortSignal: NO_TIMEOUT,
    chrome: {
      runtime: {
        id: 'self',
        onMessage: { addListener(fn) { listener = fn; } },
        onInstalled: noop,
        async getPlatformInfo() { return {}; },
      },
      permissions: { async contains() { return installed.length > 0; }, onAdded: { addListener: onPermission } },
      management: { onInstalled: noop, onUninstalled: noop, onEnabled: noop, onDisabled: noop, async getAll() { return installed; } },
      action: { openPopup, async setBadgeText({ text }) { badge.text = text; }, async setBadgeBackgroundColor() {} },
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
  return { ask, store, badge, now: () => context.clock };
}

async function until(check) {
  for (let i = 0; i < 200 && !check(); i++) await new Promise((resolve) => setTimeout(resolve, 5));
  assert.ok(check(), 'timed out');
}

async function scanInBackground(payload, installedVersion) {
  const requests = [];
  const { ask, store } = startWorker({
    store: {
      // Records written by earlier popup versions carry a score and no projection.
      ['es_scan_' + payload.extension_id]: { state: 'ok', score: 99, riskLevel: 'LOW' },
      ['es_scan_2_' + payload.extension_id]: { score: 99, decision: { verdict: 'ALLOW' }, coverage: {} },
    },
    fetch: async (url, options) => {
      requests.push({ url, method: options?.method ?? 'GET' });
      return { ok: true, status: 200, json: async () => structuredClone(payload) };
    },
  });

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

const reply = (status, body) => ({ ok: status === 200, status, json: async () => structuredClone(body) });

test('the daily limit stops the queue and keeps the server message', async () => {
  const ids = ['b', 'c', 'd'].map((c) => c.repeat(32));
  const triggers = [];
  const { ask, store } = startWorker({
    fetch: async (url) => {
      if (!url.endsWith('/trigger')) return reply(200, { _st: 'not_found' });
      triggers.push(url);
      return reply(429, { detail: { error_code: 'DAILY_DEEP_SCAN_LIMIT', message: 'Daily limit.', reset_at: '2099-01-01T00:00:00+00:00' } });
    },
  });
  await ask({ action: 'queueScans', extensionIds: ids });
  const records = () => ids.map((id) => store['es_scan_3_' + id]);
  await until(() => records().every((r) => r?.state === 'limit'));
  assert.equal(triggers.length, 1);
  for (const rec of records()) {
    assert.equal(rec.message, 'Daily limit.');
    assert.equal(rec.until, Date.parse('2099-01-01T00:00:00+00:00'));
  }
});

test('a wait between two scans is waited out once, unless the day is used up', async () => {
  for (const remaining of [1, 0]) {
    let triggers = 0;
    const { ask, store } = startWorker({
      fetch: async (url) => {
        if (url.endsWith('/api/limits/deep-scan')) return reply(200, { limit: 1, remaining });
        if (url.endsWith('/trigger')) {
          triggers++;
          return triggers === 1
            ? reply(429, { detail: { error_code: 'SCAN_COOLDOWN', message: 'Please wait.', retry_after_seconds: 0.01 } })
            : reply(200, { status: 'completed', already_scanned: true });
        }
        return reply(200, triggers < 2 ? { _st: 'not_found' }
          : { status: 'completed', manifest: { version: '1.0.0' }, governance_bundle: { decision: { final_verdict: 'ALLOW' } } });
      },
    });
    await ask({ action: 'scanExtension', extensionId: ID });
    assert.equal(triggers, remaining ? 2 : 1);
    assert.equal(store[RECORD_KEY].state, remaining ? 'ok' : 'limit');
  }
});

test('a scan attempt the server no longer follows still finds its report', async () => {
  let triggered = false;
  const { ask, store } = startWorker({
    fetch: async (url) => {
      if (url.endsWith('/trigger')) { triggered = true; return reply(200, { status: 'running', attempt_id: 'abc' }); }
      if (url.includes('/status/')) return reply(404, { detail: 'Scan attempt is no longer available' });
      return reply(200, triggered
        ? { status: 'completed', manifest: { version: '1.0.0' }, governance_bundle: { decision: { final_verdict: 'ALLOW' } } }
        : { _st: 'not_found' });
    },
  });
  await ask({ action: 'scanExtension', extensionId: ID });
  assert.equal(store[RECORD_KEY].state, 'ok');
});

test('a result for an older version is scanned again, a current one is not', async () => {
  for (const [scanned, expected] of [['0.9.0', 1], ['1.0.0', 0], ['1.1.0', 0]]) {
    let triggers = 0;
    const saved = (version) => ({ status: 'completed', manifest: { version }, governance_bundle: { decision: { final_verdict: 'ALLOW' } } });
    const { ask, store } = startWorker({
      installed: [{ id: ID, type: 'extension', version: '1.0.0', enabled: true }],
      fetch: async (url) => {
        if (url.endsWith('/trigger')) { triggers++; return reply(200, { status: 'running', attempt_id: 'abc' }); }
        if (url.includes('/status/')) return reply(200, { status: 'completed' });
        return reply(200, saved(triggers ? '1.0.0' : scanned));
      },
    });
    await ask({ action: 'scanExtension', extensionId: ID });
    assert.equal(triggers, expected, scanned);
    assert.equal(store[RECORD_KEY].projection.scannedVersion, expected ? '1.0.0' : scanned);
  }
});

test('a failed scan is tried again, and its status is read by attempt id', async () => {
  const urls = [];
  let done = false;
  const { ask, store } = startWorker({
    fetch: async (url) => {
      urls.push(url);
      if (url.endsWith('/trigger')) return reply(200, { status: 'running', attempt_id: 'abc' });
      if (url.includes('/status/')) { done = true; return reply(200, { status: 'completed', scanned: true }); }
      return reply(200, done
        ? { status: 'completed', manifest: { version: '1.0.0' }, governance_bundle: { decision: { final_verdict: 'ALLOW' } } }
        : { status: 'failed' });
    },
  });
  await ask({ action: 'scanExtension', extensionId: ID });
  assert.ok(urls.some((u) => u.endsWith('/api/scan/status/' + ID + '?attempt_id=abc')));
  assert.equal(store[RECORD_KEY].projection.decision.verdict, 'ALLOW');
});

test('the toolbar number counts Blocked extensions that are on, at the installed version', async () => {
  const ids = ['b', 'c', 'd', 'e'].map((c) => c.repeat(32));
  const saved = (verdict, scannedVersion) => ({ t: 5, d: { decision: { verdict }, coverage: {}, scannedVersion } });
  const { ask, badge } = startWorker({
    fetch: async () => { throw new Error('no request expected'); },
    installed: ids.map((id, i) => ({ id, type: 'extension', version: '1.0.0', enabled: i !== 1 })),
    store: {
      ['es:3:' + ids[0] + ':1.0.0']: saved('BLOCK', '1.0.0'),       // looked up by the popup
      ['es:3:' + ids[1] + ':1.0.0']: saved('BLOCK', '1.0.0'),       // switched off
      ['es:3:' + ids[2] + ':1.0.0']: saved('BLOCK', '0.9.0'),       // another version
      ['es_scan_3_' + ids[3]]: { state: 'ok', t: 9, projection: saved('BLOCK', '1.0.0').d },
    },
  });
  await ask({ action: 'refreshBadge' });
  assert.equal(badge.text, '2');
});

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

test('the popup opens again when Chrome\u2019s question is answered with Allow', async () => {
  const start = (openPopup) => {
    let added;
    startWorker({ fetch: async () => reply(200, {}), openPopup, onPermission: (fn) => { added = fn; } });
    return added;
  };
  let opened = 0;
  const added = start(async () => { opened++; });
  added({ permissions: ['storage'] });
  assert.equal(opened, 0);
  added({ permissions: ['management'] });
  assert.equal(opened, 1);
  start(async () => { throw new Error('No active window'); })({ permissions: ['management'] });
  start(undefined)({ permissions: ['management'] });   // older Chrome
  await new Promise((resolve) => setTimeout(resolve, 10));
});

/* ── Popup ── */

test('the first screen says what Chrome asks and what is sent, without a click', () => {
  const { document } = new JSDOM(readSource('popup.html')).window;
  const text = document.getElementById('aboutData');
  assert.equal(text.closest('[hidden]').id, 'onboarding', 'nothing but the screen itself is hidden before it opens');
  assert.match(text.textContent, /^Chrome will ask .* IDs are sent to extensionshield\.com/);
  assert.equal(document.getElementById('grantBtn').getAttribute('aria-describedby'), 'aboutData');
  assert.equal(document.getElementById('scanSignIn').href, SIGN_IN);
});

async function openPopup({ batch, cached = {}, cachedAt = Date.now() - 3600e3, records = {}, extensions, warnings = {} } = {}) {
  const exts = extensions ?? [{ id: ID, name: 'Fixture', version: '1.0.0', enabled: true, type: 'extension' }];
  const html = readSource('popup.html').replace(/<script[^>]*><\/script>/g, '');
  const dom = new JSDOM(html, { runScripts: 'outside-only', url: 'https://popup.test/popup.html' });
  const { window } = dom;
  // jsdom has no modal dialogs.
  window.HTMLDialogElement.prototype.showModal = function () { this.open = true; };
  window.HTMLDialogElement.prototype.close = function (value) { this.returnValue = value; this.open = false; this.onclose?.(); };
  const store = { ...records };
  for (const [id, row] of Object.entries(cached)) {
    const ext = exts.find((e) => e.id === id);
    store['es:3:' + id + ':' + ext.version] = { t: cachedAt, d: row };
  }
  const requests = [];
  const messages = [];
  const changeListeners = [];
  window.AbortSignal = NO_TIMEOUT;
  window.fetch = async (url, options) => {
    requests.push({ url, options });
    return batch(url, options);
  };
  window.chrome = {
    runtime: {
      id: 'self',
      getManifest: () => ({ version: '1.2.1' }),
      async sendMessage(msg) { messages.push(msg); return { queued: 0 }; },
    },
    permissions: { async contains() { return true; }, async request() { return true; } },
    management: {
      async getAll() { return structuredClone(exts); },
      async setEnabled(id, on) { const e = exts.find((x) => x.id === id); if (!e.damaged) e.enabled = on; },
      async get(id) { return structuredClone(exts.find((e) => e.id === id)); },
      async getPermissionWarningsByManifest() { return ['every site']; },
      async getPermissionWarningsById(id) { return warnings[id] ?? []; },
      onEnabled: { addListener() {} }, onDisabled: { addListener() {} },
      onInstalled: { addListener() {} }, onUninstalled: { addListener() {} },
    },
    storage: {
      onChanged: { addListener(fn) { changeListeners.push(fn); } },
      local: {
        async get(keys) {
          return Object.fromEntries([].concat(keys).filter((k) => k in store).map((k) => [k, structuredClone(store[k])]));
        },
        async set(entries) { Object.assign(store, structuredClone(entries)); },
      },
    },
  };
  window.eval(readSource('scan-decision.js'));
  window.eval(readSource('popup.js'));
  const settle = () => new Promise((resolve) => setTimeout(resolve, 30));
  await settle();
  const rows = () => [...window.document.querySelectorAll('#rows .ext-row')].map((node) => ({
    id: node.dataset.id,
    name: node.querySelector('.row-name').textContent,
    label: node.querySelector('.verdict').textContent,
    tone: node.querySelector('.verdict').className,
    open: () => node.querySelector('.row-main').click(),
  }));
  const headline = () => window.document.getElementById('headline').textContent;
  const report = () => ({
    card: window.document.querySelector('#report .card').className,
    verdict: window.document.querySelector('#report h2').textContent,
    text: window.document.querySelector('#report .card p').textContent.replaceAll('\u2060', ''),
    answers: [...window.document.querySelectorAll('#report dd')].map((n) => n.textContent),
    main: window.document.querySelector('#report [data-focus="main"]'),
  });
  const click = async (id) => { window.document.getElementById(id).click(); await settle(); };
  const enabled = () => exts.filter((e) => e.enabled).map((e) => e.name);
  return { window, rows, headline, report, click, enabled, exts, requests, messages, store, settle, changeListeners };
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
  const { rows, window, report, headline } = await openPopup({ batch: batchOk({ [ID]: ALLOW_WITH_ASSESSMENTS }) });
  const [row] = rows();
  assert.equal(row.label, 'Allowed');
  assert.match(row.tone, /v-allowed/);
  assert.equal(headline(), 'Nothing needs a look');
  row.open();
  assert.deepEqual(report().answers, ['Nothing found', 'Note', 'Concern']);
  assert.equal(report().main.href, 'https://extensionshield.com/scan/results/' + ID);
  assert.doesNotMatch(window.document.body.innerHTML, /\/100|\bscore\b|Not safe/i);
});

test('an allowed extension never falls back to a score-based risk label', async () => {
  const payload = { ...ALLOW_WITH_ASSESSMENTS };
  delete payload.assessments;
  const { rows, report } = await openPopup({ batch: batchOk({ [ID]: payload }) });
  assert.equal(rows()[0].label, 'Allowed');
  rows()[0].open();
  assert.deepEqual(report().answers, []);
});

test('an extension without a public verdict shows No verdict, whatever its score', async () => {
  const payload = { manifest: { version: '1.0.0' }, scoring_v2: { overall_score: 95, risk_level: 'LOW' } };
  const { rows, headline } = await openPopup({ batch: batchOk({ [ID]: payload }) });
  const [row] = rows();
  assert.equal(row.label, 'No verdict');
  assert.match(row.tone, /v-plain/);
  assert.equal(headline(), '1 without a result');
});

test('organization authority is never shown as the public verdict', async () => {
  const payload = {
    manifest: { version: '1.0.0' },
    assessments: ALLOW_WITH_ASSESSMENTS.assessments,
    governance_bundle: { decision: { final_verdict: 'BLOCK', final_authority: 'org_block' } },
  };
  const { rows, report } = await openPopup({ batch: batchOk({ [ID]: payload }) });
  assert.equal(rows()[0].label, 'No verdict');
  rows()[0].open();
  assert.deepEqual(report().answers, []);
});

test('a scan of another version is neutral and says so', async () => {
  const payload = { ...ALLOW_WITH_ASSESSMENTS, manifest: { version: '0.9.0' } };
  const { rows, headline, report } = await openPopup({ batch: batchOk({ [ID]: payload }) });
  const [row] = rows();
  assert.equal(row.label, 'Older result');
  assert.match(row.tone, /v-plain/);
  assert.equal(headline(), '1 without a result');
  row.open();
  assert.match(report().card, /card-plain/);
  assert.equal(report().verdict, 'Older result');
  assert.equal(report().text, 'Version 0.9.0 was marked Allowed. You have 1.0.0.');
});

test('a block for an older version still says Blocked', async () => {
  const payload = { manifest: { version: '0.9.0' }, governance_bundle: { decision: { final_verdict: 'BLOCK', final_authority: 'table_block' } } };
  const { rows, report } = await openPopup({ batch: batchOk({ [ID]: payload }) });
  assert.equal(rows()[0].label, 'Blocked · older');
  rows()[0].open();
  assert.equal(report().verdict, 'Blocked');
});

test('a result for a newer version is not called older', async () => {
  const payload = { ...ALLOW_WITH_ASSESSMENTS, manifest: { version: '1.0.10' } };
  const { rows, report } = await openPopup({ batch: batchOk({ [ID]: payload }) });
  assert.equal(rows()[0].label, 'Allowed · newer');
  rows()[0].open();
  assert.equal(report().main.textContent, 'See the full report');
});

const OLD_REPORT = {
  status: 'completed', manifest: { version: '0.9.0' }, rescan_needed: true,
  governance_bundle: { decision: { final_verdict: 'NEEDS_REVIEW', final_authority: 'rescan_required', final_reasons: [
    'Rescan needed: this report was made before the current checks, so its findings could not be re-checked.', 'An old finding',
  ] } },
};
/** A site that answers with these results, and says it can scan older ones again. */
const canRescan = (payloads, rescans = true) => async (url) => reply(200, url.endsWith('/api/limits/deep-scan') ? { limit: 1, remaining: 1, rescans } : payloads);
const rescanButton = (window) => window.document.querySelector('[data-focus="rescan"]');
const noticeOf = (window) => window.document.querySelector('.report-foot .notice')?.textContent;

test('Rescan asks for a new scan, and says so when the old result comes back', async () => {
  const payload = { ...ALLOW_WITH_ASSESSMENTS, manifest: { version: '0.9.0' } };
  const { window, rows, report, messages, settle, changeListeners } = await openPopup({ batch: canRescan({ [ID]: payload }) });
  rows()[0].open();
  await settle();
  rescanButton(window).click();
  await settle();
  assert.deepEqual(messages.filter((m) => m.action === 'queueScans').map((m) => m.extensionIds[0]), [ID]);
  assert.equal(report().verdict, 'Waiting');
  const projection = window.eval('ScanDecision').read(payload);
  const answer = async (note) => {
    for (const fn of changeListeners) fn({ [RECORD_KEY]: { newValue: { t: Date.now(), state: 'ok', projection, note } } }, 'local');
    await settle();
  };
  await answer(null);
  assert.equal(report().verdict, 'Older result');
  assert.equal(rescanButton(window), null, 'asking again would give the same answer');
  assert.match(noticeOf(window), /No newer result yet/);
  await answer('Rescans for this older report are paused.');
  assert.equal(noticeOf(window), 'Rescans for this older report are paused.');
});

test('Rescan is offered only when the server says it can', async () => {
  const older = { ...ALLOW_WITH_ASSESSMENTS, manifest: { version: '0.9.0' } };
  for (const payload of [older, { ...OLD_REPORT, manifest: { version: '1.0.0' } }]) {
    // A server that says nothing about rescans can't do them. Only a plain yes counts.
    for (const says of [null, false, 'yes', true]) {
      const { window, rows, report, settle, requests } = await openPopup({ batch: canRescan({ [ID]: payload }, says) });
      rows()[0].open();
      await settle();
      assert.equal(report().verdict, 'Older result');
      assert.equal(!!rescanButton(window), says === true, String(says));
      assert.equal(report().main.textContent, 'See the full report');
      assert.equal(report().main.classList.contains('btn-quiet'), says === true, 'one main button');
      assert.equal(requests.filter((q) => q.url.endsWith('/api/limits/deep-scan')).length, 1);
    }
  }
});

test('a rescan that fails keeps the result we had, and says what happened', async () => {
  const payload = { ...ALLOW_WITH_ASSESSMENTS, manifest: { version: '0.9.0' } };
  const { window, rows, report, settle, changeListeners } = await openPopup({ batch: canRescan({ [ID]: payload }) });
  rows()[0].open();
  await settle();
  const fail = async (record) => {
    for (const state of ['scanning', record.state]) {
      for (const fn of changeListeners) fn({ [RECORD_KEY]: { newValue: { t: Date.now(), ...record, state } } }, 'local');
      await settle();
    }
  };
  await fail({ state: 'error' });
  assert.equal(report().verdict, 'Older result');
  assert.equal(noticeOf(window), 'The rescan didn’t finish.');
  assert.equal(rescanButton(window).textContent, 'Try again');
  await fail({ state: 'offline' });
  assert.match(noticeOf(window), /Check your internet/);
  assert.ok(rescanButton(window));
  await fail({ state: 'error', message: 'The server said why.' });
  assert.equal(noticeOf(window), 'The server said why.');
  assert.equal(rescanButton(window), null);
  await fail({ state: 'limit', until: Date.now() + 3600e3 });
  assert.match(noticeOf(window), /Sign in on extensionshield\.com/);
  assert.equal(rescanButton(window), null);
  assert.deepEqual([...window.document.querySelectorAll('.foot-actions > *')].map((n) => n.textContent), ['See the full report', 'Sign in to scan more']);
});

test('long sections start closed, and stay open while a scan changes the page', async () => {
  const payload = { ...ALLOW_WITH_ASSESSMENTS, manifest: { version: '0.9.0' }, governance_bundle: { decision: { final_verdict: 'NEEDS_REVIEW', final_authority: 'table_concern', final_reasons: ['One', 'Two'] } } };
  const { window, rows, settle, changeListeners } = await openPopup({ batch: batchOk({ [ID]: payload }) });
  const found = () => window.document.querySelector('details[data-key="found"]');
  rows()[0].open();
  assert.equal(window.document.querySelectorAll('#report details[open]').length, 0);
  assert.equal(found().querySelector('.count').textContent, '2');
  found().open = true;
  const projection = window.eval('ScanDecision').read(payload);
  for (const fn of changeListeners) fn({ [RECORD_KEY]: { newValue: { t: Date.now(), state: 'ok', projection } } }, 'local');
  await settle();
  assert.equal(found().open, true);
  window.document.querySelector('[data-focus="back"]').click();
  rows()[0].open();
  assert.equal(found().open, false);
});

test('the reasons are the server\u2019s own words', async () => {
  const reasons = ['Sends data out, and the listing declares no third parties', 'No privacy policy provided'];
  const payload = { ...ALLOW_WITH_ASSESSMENTS, governance_bundle: { decision: { final_verdict: 'NEEDS_REVIEW', final_authority: 'table_concern', final_reasons: reasons } } };
  const { window, rows } = await openPopup({ batch: batchOk({ [ID]: payload }) });
  rows()[0].open();
  assert.deepEqual([...window.document.querySelectorAll('[data-key="found"] li')].map((n) => n.textContent), reasons);
  assert.equal(rescanButton(window), null, 'a current result needs no new scan');
});

test('the server\u2019s answer about a kept old report is passed on', async () => {
  const sent = [];
  const { ask, store } = startWorker({
    fetch: async (url, options) => {
      if (!url.endsWith('/trigger')) return reply(200, OLD_REPORT);
      sent.push(JSON.parse(options.body).refresh_coverage === true);
      return sent.at(-1) ? reply(409, { detail: 'Rescans for this older report are paused.' }) : reply(200, { status: 'completed', already_scanned: true });
    },
  });
  await ask({ action: 'scanExtension', extensionId: ID });
  assert.deepEqual(sent, [false, true]);
  assert.equal(store[RECORD_KEY].state, 'ok');
  assert.equal(store[RECORD_KEY].note, 'Rescans for this older report are paused.');
});

test('a held report is scanned again once the server allows it', async () => {
  // Today's answer is the saved report. After the server change a normal request starts the scan.
  for (const startsOn of [false, true]) {
    let done = false;
    const { ask, store } = startWorker({
      fetch: async (url, options) => {
        if (url.includes('/status/')) { done = true; return reply(200, { status: 'completed', scanned: true }); }
        if (!url.endsWith('/trigger')) return reply(200, done ? ALLOW_WITH_ASSESSMENTS : OLD_REPORT);
        return (JSON.parse(options.body).refresh_coverage === true) === startsOn
          ? reply(200, { status: 'running', attempt_id: 'a1' }) : reply(200, { status: 'completed', already_scanned: true });
      },
    });
    await ask({ action: 'scanExtension', extensionId: ID });
    assert.equal(store[RECORD_KEY].state, 'ok');
    assert.equal(store[RECORD_KEY].projection.decision.verdict, 'ALLOW');
  }
});

test('a failed scan is not shown as an old report', async () => {
  // The API marks a failed scan "rescan_required" too.
  const { rows, report } = await openPopup({ batch: batchOk({ [ID]: { ...OLD_REPORT, status: 'failed', manifest: {} } }) });
  assert.equal(rows()[0].label, 'Couldn’t scan');
  rows()[0].open();
  assert.equal(report().main.textContent, 'Try again');
});

test('a rescan that is still running shows after the popup is opened again', async () => {
  const payload = { ...ALLOW_WITH_ASSESSMENTS, manifest: { version: '0.9.0' } };
  const { rows } = await openPopup({ batch: batchOk({ [ID]: payload }), records: { [RECORD_KEY]: { t: Date.now(), state: 'scanning' } } });
  assert.equal(rows()[0].label, 'Scanning…');
});

test('"Nothing found" needs full coverage, and a coverage-only review says so', async () => {
  const payload = {
    ...ALLOW_WITH_ASSESSMENTS,
    assessments: assessmentsOf(
      { level: 'none', coverage: 'partial' },
      { level: 'none', coverage: 'none' },
      { level: 'none', coverage: 'complete' },
    ),
    governance_bundle: { decision: { final_verdict: 'NEEDS_REVIEW', final_authority: 'decision_table' } },
  };
  const { rows, report } = await openPopup({ batch: batchOk({ [ID]: payload }) });
  rows()[0].open();
  assert.deepEqual(report().answers, ['Partly analyzed', 'Not analyzed', 'Nothing found']);
  assert.match(report().text, /couldn’t confirm full coverage/);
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
  assert.deepEqual(rows().map((r) => r.label), ['Blocked', 'Needs review', 'No verdict', 'Allowed']);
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
  assert.equal(rows()[0].label, 'Needs review');
  assert.equal(requests[0].options.cache, 'no-store');
  assert.equal(store['es:3:' + ID + ':1.0.0'].d.decision.verdict, 'NEEDS_REVIEW');
});

test('a result from the last minutes is not asked for again', async () => {
  const { rows, requests } = await openPopup({
    cached: { [ID]: cachedRow('ALLOW') }, cachedAt: Date.now() - 60e3, batch: () => { throw new Error('no request expected'); },
  });
  assert.equal(rows()[0].label, 'Allowed');
  assert.deepEqual(requests, []);
});

test('opening the popup with many unscanned extensions only looks them up', async () => {
  const extensions = [...'abcdefghijklmnop'].flatMap((c, i) => [c.repeat(32), (c + 'abcdefghijklmnop'[(i + 1) % 16]).repeat(16)])
    .map((id) => ({ id, name: id.slice(0, 3), version: '1.0.0', enabled: true, type: 'extension' }));
  const { rows, requests, messages, settle } = await openPopup({
    extensions, batch: batchOk(Object.fromEntries(extensions.map((e) => [e.id, { _st: 'not_found' }]))),
  });
  await settle();
  assert.equal(rows().length, 32);
  assert.ok(rows().every((r) => r.label === 'Not checked yet'));
  assert.deepEqual(requests.map((r) => r.url), ['https://extensionshield.com/api/scan/batch-results', 'https://extensionshield.com/api/limits/deep-scan']);
  assert.ok(!messages.some((m) => m.action === 'queueScans'));
});

/* ── New users: nothing or little is scanned yet, and few scans a day ── */

const NEW = [...'bcdefg'].map((c) => ({ id: c.repeat(32), name: 'New ' + c, version: '1.0.0', enabled: true, type: 'extension' }));
const RESETS = '2099-01-01T00:00:00+00:00';
const newUser = (limits, more = {}) => openPopup({
  extensions: NEW, ...more,
  batch: (url) => (url.endsWith('/deep-scan') ? reply(limits ? 200 : 503, limits)
    : reply(200, { ...Object.fromEntries(NEW.map((e) => [e.id, { _st: 'not_found' }])), ...more.scanned })),
});
const scanBox = (window) => {
  const $ = (id) => window.document.getElementById(id);
  return $('scanBox').hidden ? null : { title: $('scanTitle').textContent, note: $('scanNote').textContent, choose: !$('scanChoose').hidden, signIn: !$('scanSignIn').hidden,
    steps: [...$('scanSteps').children].map((n) => n.className) };
};

test('a new user picks what to scan, up to the limit the server gives', async () => {
  const { window, click, messages } = await newUser({ limit: 3, remaining: 3, reset_at: RESETS });
  assert.deepEqual(scanBox(window), { title: '6 not checked yet', note: 'You can scan 3 today. You choose which.', choose: true, signIn: false, steps: [] });
  await click('scanChoose');
  const boxes = [...window.document.querySelectorAll('#sheetList input')];
  const ok = window.document.getElementById('sheetOk');
  assert.ok(boxes.length === 6 && boxes.every((b) => !b.checked) && ok.disabled, 'nothing is chosen for them');
  [1, 3, 4].forEach((i) => boxes[i].click());
  assert.equal(ok.textContent, 'Scan 3');
  assert.deepEqual(boxes.map((b) => b.disabled), [true, false, true, false, false, true]);
  await click('sheetOk');
  assert.deepEqual(messages.filter((m) => m.action === 'queueScans').map((m) => [...m.extensionIds]), [[NEW[1].id, NEW[3].id, NEW[4].id]]);
  assert.deepEqual(scanBox(window), { title: 'Scanning 1 of 3', note: 'You can close this window. It keeps going.', choose: false, signIn: false, steps: ['is-now', '', ''] });
  assert.equal(window.document.querySelectorAll('#rows .switch:not(:disabled)').length, 6, 'the list stays usable');
});

test('with one scan left, another tick moves the choice', async () => {
  const { window, click } = await newUser({ limit: 1, remaining: 1, reset_at: RESETS });
  await click('scanChoose');
  const boxes = [...window.document.querySelectorAll('#sheetList input')];
  boxes[0].click(); boxes[2].click();
  assert.deepEqual(boxes.map((b) => b.checked), [false, false, true, false, false, false]);
  assert.ok(boxes.every((b) => !b.disabled));
});

test('used up or unknown limits are said, without a button that would fail', async () => {
  let box = scanBox((await newUser({ limit: 3, remaining: 0, reset_at: RESETS })).window);
  assert.match(box.note, /^3 scans used today\. More after .*\d:\d\d.*\.$/);
  assert.deepEqual([box.choose, box.signIn], [false, true]);
  box = scanBox((await newUser(null)).window);
  assert.deepEqual([box.title, box.note, box.choose, box.signIn], ['6 not checked yet', 'Open one to scan it.', false, false]);
  // The server refused one. The rows stay the same, and a known time says more than its sentence.
  const record = { t: Date.now(), state: 'limit', message: 'You’ve reached your daily scan limit.', until: Date.now() + 3600e3 };
  const refused = (reset_at) => newUser({ limit: 1, remaining: 0, reset_at }, { records: { ['es_scan_3_' + NEW[0].id]: record } });
  const { window, rows } = await refused(RESETS);
  box = scanBox(window);
  assert.equal(box.title, '6 not checked yet');
  assert.match(box.note, /^1 scan used today\. More after .*\d:\d\d.*\.$/);
  assert.ok(rows().filter((r) => NEW.some((e) => e.id === r.id)).every((r) => r.label === 'Not checked yet'));
  assert.equal(scanBox((await refused(null)).window).note, record.message, 'its own sentence when the time is unknown');
});

test('a reset on the next day says tomorrow', async () => {
  const at = async (ms) => scanBox((await newUser({ limit: 1, remaining: 0, reset_at: new Date(ms).toISOString() })).window).note;
  const midnight = new Date().setHours(24, 0, 0, 0);
  assert.match(await at(midnight + 60e3), / tomorrow\.$/);
  if (midnight - Date.now() > 5e3) assert.doesNotMatch(await at(midnight - 1), /tomorrow/);
});

test('extensions the busy site missed still count, and can be tried again', async () => {
  for (const [state, note] of [
    ['unavailable', 'We’re down right now. We’ll be back soon.'],
    ['busy', 'We’re busy right now. Try again in a minute.'],
    ['offline', 'Can’t connect. Check your internet and try again.'],
  ]) {
    const records = Object.fromEntries(NEW.map((e) => ['es:3:' + e.id + ':1.0.0', { t: Date.now() - 50e3, none: true }]));
    records['es_scan_3_' + NEW[0].id] = { t: Date.now() - 20e3, state };
    const { window, rows, messages } = await newUser({ limit: 3, remaining: 3, reset_at: RESETS }, { records });
    const box = scanBox(window);
    assert.deepEqual([box.title, box.note, box.choose], ['6 not checked yet', note, true]);
    rows().find((r) => r.id === NEW[0].id).open();
    window.document.querySelector('#report [data-focus="main"]').click();
    assert.deepEqual(JSON.parse(JSON.stringify(messages.at(-1))), { action: 'queueScans', extensionIds: [NEW[0].id] });
  }
});

test('a run goes on in the box after the popup was closed, however long it waits', async () => {
  const [a, b, c] = NEW.map((e) => e.id);
  const wait = 'Next scan in about 2 minutes. You can close this window.';
  const { window, rows, messages, requests } = await newUser({ limit: 3, remaining: 1, reset_at: RESETS }, { records: {
    'es:queue': [b, c], 'es:batch': [a, b, c],
    ['es_scan_3_' + b]: { t: Date.now(), state: 'queued', message: wait },
    ['es_scan_3_' + c]: { t: Date.now() - 3600e3, state: 'queued' },
  } });
  assert.deepEqual(scanBox(window), { title: '1 of 3 done', note: wait, choose: false, signIn: false, steps: ['is-done', 'is-now', ''] });
  assert.deepEqual(rows().slice(0, 2).map((r) => r.label), ['Waiting', 'Waiting']);
  assert.ok(messages.length, 'a stopped worker is started again');
  assert.ok(!requests.some((r) => r.url.endsWith('/deep-scan')));
});

test('"not scanned" is asked for again after a minute, so a scan made on the website shows up', async () => {
  const none = (age) => Object.fromEntries(NEW.map((e) => ['es:3:' + e.id + ':1.0.0', { t: Date.now() - age, none: true }]));
  const limits = { limit: 3, remaining: 2, reset_at: RESETS };
  let { requests } = await newUser(limits, { records: none(20e3) });
  assert.deepEqual(requests.map((r) => r.url), ['https://extensionshield.com/api/limits/deep-scan']);
  const scanned = { manifest: { version: '1.0.0' }, governance_bundle: { decision: { final_verdict: 'NEEDS_REVIEW' } } };
  const records = { ...none(120e3), ['es_scan_3_' + NEW[2].id]: { t: Date.now() - 60e3, state: 'ok', projection: cachedRow('ALLOW') } };
  const user = await newUser(limits, { records, scanned: { [NEW[0].id]: scanned } });
  const label = (id) => user.rows().find((r) => r.id === id).label;
  assert.deepEqual(NEW.slice(0, 3).map((e) => label(e.id)), ['Needs review', 'Not checked yet', 'Allowed'], 'scanned on the website, not scanned, scanned while closed');
  assert.equal(user.requests.filter((r) => r.url.endsWith('/batch-results')).length, 1);
});

test('after "Sign in to scan more" the next popup asks at once', async () => {
  const limits = { limit: 1, remaining: 0, reset_at: RESETS };
  const none = Object.fromEntries(NEW.map((e) => ['es:3:' + e.id + ':1.0.0', { t: Date.now() - 5e3, none: true }]));
  const first = await newUser(limits, { records: none });
  assert.ok(!first.requests.some((r) => r.url.endsWith('/batch-results')));
  const link = first.window.document.getElementById('scanSignIn');
  link.addEventListener('click', (e) => e.preventDefault());
  link.click();
  const visit = first.store['es:site-scan'];
  assert.ok(Date.now() - visit.t < 5e3);
  first.window.close();
  const scanned = { [NEW[0].id]: { manifest: { version: '1.0.0' }, governance_bundle: { decision: { final_verdict: 'NEEDS_REVIEW' } } } };
  const label = async (t) => {
    const { window, rows } = await newUser(limits, { records: { ...none, 'es:site-scan': { id: null, t } }, scanned });
    const text = rows().find((r) => r.id === NEW[0].id).label;
    window.close();
    return text;
  };
  assert.equal(await label(visit.t), 'Needs review');
  assert.equal(await label(Date.now() - 3600e3), 'Not checked yet', 'only for a while');
});

test('opening one that needs a rescan asks once whether the website has a newer result', async () => {
  const fresh = { manifest: { version: '1.0.0' }, governance_bundle: { decision: { final_verdict: 'NEEDS_REVIEW' } } };
  for (const [age, asked] of [[120e3, 1], [20e3, 0]]) {
    const old = cachedRow('ALLOW');
    old.decision.authority = 'rescan_required';
    const { rows, requests, settle } = await openPopup({ cached: { [ID]: old }, cachedAt: Date.now() - age, batch: batchOk({ [ID]: fresh }) });
    assert.equal(rows()[0].label, 'Older result');
    assert.equal(requests.length, 0);
    rows()[0].open();
    await settle();
    assert.equal(requests.filter((q) => q.url.endsWith('/batch-results')).length, asked);
    assert.equal(rows()[0].label, asked ? 'Needs review' : 'Older result');
  }
});

test('a busy or unreachable site is asked once more at most, not once per extension', async () => {
  for (const [status, state, expected] of [[500, 'unavailable', 2], [503, 'unavailable', 2], [522, 'unavailable', 2], [429, 'busy', 2], [0, 'offline', 1]]) {
    let triggers = 0;
    const { ask, store } = startWorker({
      fetch: async (url) => {
        if (!url.endsWith('/trigger')) return reply(200, { _st: 'not_found' });
        triggers++;
        if (!status) throw new Error('offline');
        return reply(status, {});
      },
    });
    const ids = NEW.slice(0, 3).map((e) => e.id);
    await ask({ action: 'queueScans', extensionIds: ids });
    await until(() => ids.every((id) => store['es_scan_3_' + id]?.state === state));
    assert.equal(triggers, expected);
  }
});

test('the status of a running scan is asked less and less often', async () => {
  for (const [minutes, most] of [[1, 7], [5, 20]]) {
    let polls = 0;
    let start;
    const worker = startWorker({ timed: true, fetch: async (url) => {
      if (url.endsWith('/trigger')) { start = worker.now(); return reply(200, { status: 'running', attempt_id: 'a1' }); }
      const done = start && worker.now() - start >= minutes * 60e3;
      if (url.includes('/status/')) { polls++; return reply(200, { status: done ? 'completed' : 'running' }); }
      return reply(200, done ? ALLOW_WITH_ASSESSMENTS : { _st: 'not_found' });
    } });
    await worker.ask({ action: 'scanExtension', extensionId: ID });
    assert.equal(worker.store[RECORD_KEY].state, 'ok');
    assert.ok(polls <= most, `${polls} questions in ${minutes} min`);
  }
});

test('three chosen scans run one after another, with the server\u2019s wait between them', async () => {
  const ids = NEW.slice(0, 3).map((e) => e.id);
  const started = {};
  let last = -Infinity;
  const worker = startWorker({ timed: true, fetch: async (url, options) => {
    const now = worker.now();
    if (url.endsWith('/deep-scan')) return reply(200, { limit: 3, remaining: 3 - Object.keys(started).length });
    if (url.endsWith('/trigger')) {
      const id = JSON.parse(options.body).url.slice(-32);
      if (now - last < 180e3) return reply(429, { detail: { error_code: 'SCAN_COOLDOWN', message: 'Wait.', retry_after_seconds: Math.ceil((180e3 - now + last) / 1000) } });
      started[id] = last = now;
      return reply(200, { status: 'running', attempt_id: 'a' });
    }
    const id = url.match(/[a-p]{32}/)[0];
    const done = started[id] && now - started[id] > 50e3;
    return reply(200, url.includes('/status/') ? { status: done ? 'completed' : 'running' } : done ? ALLOW_WITH_ASSESSMENTS : { _st: 'not_found' });
  } });
  await worker.ask({ action: 'queueScans', extensionIds: ids });
  assert.deepEqual(worker.store['es:batch'], ids);
  await until(() => ids.every((id) => worker.store['es_scan_3_' + id]?.state === 'ok') && !worker.store['es:queue'].length);
  assert.deepEqual(Object.keys(started), ids);
});

test('an extension Chrome refuses to turn on stays off and points to Chrome’s own page', async () => {
  const { window, settle, enabled, store } = await openPopup({
    extensions: [{ id: ID, name: 'Fixture', version: '1.0.0', enabled: false, damaged: true, type: 'extension' }],
    batch: batchOk({ [ID]: { _st: 'not_found' } }),
  });
  window.document.querySelector('#rows .switch').click();
  await settle();
  assert.deepEqual(enabled(), []);
  const text = (id) => window.document.getElementById(id).textContent;
  assert.equal(window.document.getElementById('sheet').open, true);
  assert.equal(text('sheetTitle'), 'Chrome couldn’t turn on Fixture');
  // It moves below the others, with Repair in place of the switch.
  assert.equal(window.document.querySelector('#rows .ext-row'), null);
  assert.equal(window.document.getElementById('repair').hidden, false);
  assert.equal(window.document.getElementById('repair').open, true);
  assert.equal(text('repairTitle'), '1 needs repair');
  assert.match(window.document.querySelector('#repairRows .repair-btn button').textContent, /Repair/);
  assert.equal(window.document.querySelector('#repairRows .repair-btn a').href, 'https://chromewebstore.google.com/detail/' + ID);
  assert.equal(window.document.querySelector('#repairRows .switch'), null);
  assert.deepEqual(store['es:refused'], { [ID]: '1.0.0' });
  assert.match(text('sheetText'), /^This extension may have been corrupted\. .*Repair/);
});

test('a repaired or removed extension is no longer called corrupted', async () => {
  const batch = batchOk({ [ID]: { _st: 'not_found' } });
  const records = { 'es:refused': { [ID]: '1.0.0', ['z'.repeat(32)]: '1.0.0' } };
  const ext = { id: ID, name: 'Fixture', version: '1.0.0', type: 'extension' };
  const off = await openPopup({ extensions: [{ ...ext, enabled: false }], batch, records });
  assert.equal(off.window.document.querySelectorAll('#repairRows .ext-row').length, 1);
  assert.equal(off.window.document.getElementById('repair').open, false);
  assert.deepEqual(off.store['es:refused'], { [ID]: '1.0.0' });
  const on = await openPopup({ extensions: [{ ...ext, enabled: true }], batch, records });
  assert.equal(on.rows()[0].label, 'Not checked yet');
  assert.deepEqual(on.store['es:refused'], {});
  assert.equal(on.window.document.getElementById('repair').hidden, true);
});

test('the report lists the permissions in Chrome’s own words', async () => {
  const payload = { ...ALLOW_WITH_ASSESSMENTS };
  const { window, rows, settle } = await openPopup({ batch: batchOk({ [ID]: payload }), warnings: { [ID]: ['Read your tabs'] } });
  rows()[0].open();
  await settle();
  assert.deepEqual([...window.document.querySelectorAll('[data-key="permissions"] li')].map((n) => n.textContent), ['Read your tabs']);
});

test('a cached Allowed that cannot be re-checked is shown as unconfirmed, not Allowed', async () => {
  const { rows } = await openPopup({ cached: { [ID]: cachedRow('ALLOW') }, batch: () => { throw new Error('offline'); } });
  const [row] = rows();
  assert.equal(row.label, 'Couldn’t check now');
  assert.match(row.tone, /v-plain/);
});

test('a cached Review stays visible when the service is unreachable', async () => {
  const { rows } = await openPopup({ cached: { [ID]: cachedRow('NEEDS_REVIEW') }, batch: () => { throw new Error('offline'); } });
  assert.equal(rows()[0].label, 'Needs review');
});

test('cache entries from earlier popup versions are ignored', async () => {
  const { rows, requests } = await openPopup({
    records: { ['es:' + ID + ':1.0.0']: { t: Date.now(), d: { ...cachedRow('ALLOW'), score: 98, riskLevel: 'LOW' } } },
    batch: () => { throw new Error('offline'); },
  });
  assert.equal(requests.length, 1);
  assert.equal(rows()[0].label, 'Couldn’t check now');
});

test('the popup renders a service worker record from its decision projection', async () => {
  const notFound = { [ID]: { _st: 'not_found' } };
  const { rows, report, settle, changeListeners, messages } = await openPopup({ batch: batchOk(notFound) });
  assert.equal(rows()[0].label, 'Not checked yet');
  assert.ok(!messages.some((m) => m.action === 'queueScans'), 'a scan starts only when the user asks');
  rows()[0].open();
  report().main.click();
  await settle();
  assert.equal(report().verdict, 'Waiting');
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
  assert.equal(row.label, 'Blocked');
  assert.deepEqual(report().answers, ['Violation', 'Partly analyzed', 'Not analyzed']);
});

test('a name we have not scanned offers a Chrome Web Store search', async () => {
  const batch = (url) => (url.includes('/api/recent') ? reply(200, { recent: [] }) : reply(200, {}));
  const { window, click, settle } = await openPopup({ batch });
  const $ = (id) => window.document.getElementById(id);
  await click('searchBtn');
  $('scanUrlInput').value = 'recipe & saver';
  $('scanUrlInput').dispatchEvent(new window.Event('input'));
  assert.ok($('storeLink').hidden);
  await click('lookupBtn');
  assert.ok(!$('storeLink').hidden);
  assert.equal($('storeLink').href, 'https://chromewebstore.google.com/search/recipe%20%26%20saver');
  $('scanUrlInput').dispatchEvent(new window.Event('input'));
  await settle();
  assert.ok($('storeLink').hidden, 'typing again starts over');
});

test('the light or dark button follows the system until the person picks', () => {
  const dom = new JSDOM('<button id="themeBtn"></button>', { runScripts: 'outside-only', url: 'https://popup.test/' });
  const { window } = dom;
  let systemDark = false;
  window.matchMedia = () => ({ matches: systemDark });
  const theme = () => window.document.documentElement.dataset.theme;
  const press = () => window.document.getElementById('themeBtn').click();
  window.eval(readSource('theme.js'));
  assert.equal(theme(), 'light');
  press();
  assert.equal(theme(), 'dark');
  assert.equal(window.localStorage.getItem('es:theme'), 'dark');
  press();
  assert.equal(theme(), 'light');
  assert.equal(window.localStorage.getItem('es:theme'), null, 'same as the system: follow it again');
});

test('an unscanned extension shows the scans left today, or the website when none are', async () => {
  for (const [remaining, label, note] of [
    [1, 'Scan now', '1 new scan left today'],
    [0, 'Sign in to scan more', 'No new scans left today. Opens on extensionshield.com'],
  ]) {
    const batch = (url) => (url.endsWith('/api/limits/deep-scan') ? reply(200, { limit: 1, remaining }) : reply(200, { [ID]: { _st: 'not_found' } }));
    const { rows, report, window, settle, messages } = await openPopup({ batch });
    rows()[0].open();
    await settle();
    assert.equal(report().main.textContent, label);
    assert.equal(window.document.querySelector('.report-foot p').textContent, note);
    if (!remaining) assert.equal(report().main.href, SIGN_IN + '%3Furl%3D' + ID);
    assert.ok(!messages.some((m) => m.action === 'queueScans'), 'nothing is scanned without a click');
  }
});

test('a reached limit says when it ends and links to the website', async () => {
  const until = Date.now() + 3600e3;
  const { rows, report } = await openPopup({
    batch: batchOk({ [ID]: { _st: 'not_found' } }),
    records: { [RECORD_KEY]: { t: Date.now(), state: 'limit', message: 'Daily limit.', until } },
  });
  rows()[0].open();
  assert.equal(report().verdict, 'Not checked yet');
  assert.match(report().text, /^Sign in on extensionshield\.com to scan more, or try again after .*\d:\d\d.*\.$/);
  assert.equal(report().main.href, SIGN_IN + '%3Furl%3D' + ID);
});

test('a report from an older scanner says so in the server\u2019s words', async () => {
  for (const version of ['1.0.0', '0.9.0']) {
    const payload = { ...OLD_REPORT, manifest: { version } };
    const { window, rows, report, settle } = await openPopup({ batch: canRescan({ [ID]: payload }) });
    assert.equal(rows()[0].label, 'Older result');
    rows()[0].open();
    await settle();
    assert.equal(report().text, 'This report was made before the current checks, so its findings could not be re-checked.');
    assert.equal(rescanButton(window).textContent, 'Rescan');
    assert.equal(window.document.querySelector('[data-key="found"]'), null, 'findings it could not check are not shown');
    assert.equal(/Scanned 0\.9\.0\. You have 1\.0\.0\./.test(window.document.querySelector('#report .card').textContent), version === '0.9.0');
  }
});

/* ── Modes ── */

function installSome() {
  const make = (c, name, enabled, extra = {}) => ({ id: c.repeat(32), name, version: '1.0.0', type: 'extension', enabled, ...extra });
  return {
    batch: batchOk({}),
    extensions: [
      make('b', 'Wide', true, { hostPermissions: ['<all_urls>'] }),
      make('c', 'Page script', true),                                // only its warning says so
      make('d', 'Narrow', true, { hostPermissions: ['https://example.com/*'] }),
      make('e', 'Was off', false),
      make('f', 'Work', true, { mayDisable: false, hostPermissions: ['*://*/*'] }),
    ],
    warnings: { ['c'.repeat(32)]: ['every site'] },
  };
}

test('pause asks first, keeps locked extensions on, and resume restores what was on', async () => {
  const { click, enabled, headline, store } = await openPopup(installSome());
  await click('pauseBtn');
  await click('sheetCancel');
  assert.deepEqual(enabled(), ['Wide', 'Page script', 'Narrow', 'Work']);
  await click('pauseBtn');
  await click('sheetOk');
  assert.deepEqual(enabled(), ['Work']);
  assert.equal(headline(), 'Paused, 1 on');
  assert.equal(store['es:mode'].name, 'paused');
  await click('pauseBtn');
  assert.deepEqual(enabled(), ['Wide', 'Page script', 'Narrow', 'Work']);
  assert.equal(store['es:mode'].name, 'everyday');
});

test('Privacy mode turns off what can read every site, except what the user keeps', async () => {
  const { window, click, enabled } = await openPopup(installSome());
  await click('privacyBtn');
  assert.deepEqual(enabled(), ['Wide', 'Page script', 'Narrow', 'Work'], 'opening the tab changes nothing');
  assert.equal(window.document.getElementById('bulkBtn').textContent, 'Turn off 2');
  await click('bulkBtn');
  const boxes = [...window.document.querySelectorAll('#sheetList input')];
  assert.deepEqual(boxes.map((b) => b.value[0]), ['c', 'b']);
  // Everything is ticked to start with, and one box changes them all.
  const all = window.document.getElementById('allBox');
  const ok = window.document.getElementById('sheetOk');
  const press = (box) => box.click();
  assert.ok(boxes.every((b) => b.checked) && all.checked);
  assert.equal(ok.textContent, 'Turn off 2');
  press(all);
  assert.ok(boxes.every((b) => !b.checked) && ok.disabled);
  press(all);
  press(boxes[0]);
  assert.equal(all.indeterminate, true);
  assert.equal(ok.textContent, 'Turn off 1');
  await click('sheetOk');
  assert.deepEqual(enabled(), ['Page script', 'Narrow', 'Work']);
  await click('pauseBtn');
  await click('sheetOk');
  await click('pauseBtn');
  assert.deepEqual(enabled(), ['Page script', 'Narrow', 'Work'], 'resuming goes back to Privacy');
  const bulk = () => window.document.getElementById('bulkBtn').textContent;
  const pressed = (id) => window.document.getElementById(id).getAttribute('aria-pressed');
  assert.equal(bulk(), 'Turn back on');
  await click('bulkBtn');
  assert.deepEqual(enabled(), ['Wide', 'Page script', 'Narrow', 'Work']);
  assert.equal(pressed('privacyBtn'), 'true', 'it stays on the Privacy tab');
  assert.equal(bulk(), 'Turn off 1');
});

test('the Privacy tab lists only what can read every site, and marks what stays on', async () => {
  const { click, rows, headline } = await openPopup({ ...installSome(), records: { 'es:privacy-seen': true, 'es:privacy-keep': ['b'.repeat(32)] } });
  const names = () => rows().map((r) => r.name);
  await click('everydayBtn');
  assert.equal(names().length, 5);
  await click('privacyBtn');
  assert.deepEqual(names().sort(), ['Page script', 'Wide', 'Work']);
  assert.equal(headline(), '3 can read every site');
  assert.deepEqual(rows().map((r) => [r.name, r.label]), [['Page script', ''], ['Wide', 'Stays on'], ['Work', 'Stays on']]);
  await click('bulkBtn');
  assert.equal(headline(), '1 off for now');
  assert.deepEqual(names().sort(), ['Page script', 'Wide', 'Work'], 'what was turned off is still listed');
  await click('everydayBtn');
  assert.equal(names().length, 5);
});

test('moving between the tabs never turns anything on or off', async () => {
  const { window, click, enabled, headline } = await openPopup({ ...installSome(), records: { 'es:privacy-seen': true } });
  const everything = ['Wide', 'Page script', 'Narrow', 'Work'];
  const bulk = () => window.document.getElementById('bulkBtn');
  await click('privacyBtn');
  await click('everydayBtn');
  await click('privacyBtn');
  assert.deepEqual(enabled(), everything);
  await click('bulkBtn');
  assert.deepEqual(enabled(), ['Narrow', 'Work'], 'the second time it asks nothing');
  await click('everydayBtn');
  assert.deepEqual(enabled(), ['Narrow', 'Work']);
  assert.equal(headline(), 'Privacy mode is on');
  await click('bulkBtn');
  assert.deepEqual(enabled(), everything);
  assert.equal(bulk().hidden, true);
  await click('privacyBtn');
  assert.deepEqual(enabled(), everything, 'going back does not turn them off again');
});

test('one turned off by hand in Privacy mode stays off after it', async () => {
  const { window, click, enabled, settle } = await openPopup({ ...installSome(), records: { 'es:privacy-seen': true } });
  await click('privacyBtn');
  await click('bulkBtn');
  await click('everydayBtn');
  [...window.document.querySelectorAll('#rows .ext-row')].find((n) => n.dataset.id[0] === 'd').querySelector('.switch').click();
  await settle();
  assert.deepEqual(enabled(), ['Work']);
  await click('privacyBtn');
  await click('bulkBtn');
  assert.deepEqual(enabled(), ['Wide', 'Page script', 'Work'], 'Narrow stays off');
});

test('the choice can be changed while Privacy mode is on', async () => {
  const { window, click, enabled, store } = await openPopup({ ...installSome(), records: { 'es:privacy-seen': true } });
  await click('privacyBtn');
  await click('bulkBtn');
  await click('chooseBtn');
  window.document.querySelectorAll('#sheetList input')[1].click();
  await click('sheetOk');
  assert.deepEqual(enabled(), ['Wide', 'Narrow', 'Work']);
  assert.equal(store['es:mode'].before.length, 4, 'what was on before is kept');
  await click('bulkBtn');
  assert.deepEqual(enabled(), ['Wide', 'Page script', 'Narrow', 'Work']);
});

const named = (name) => Object.assign(new Error(name), { name });

test('the popup says who has the problem: us, too many requests, or the connection', async () => {
  const cases = [
    [() => reply(502, {}), 'We’re down right now'],
    [() => { throw named('TimeoutError'); }, 'We’re down right now'],
    [() => { throw named('SyntaxError'); }, 'We’re down right now'],
    [() => reply(429, {}), 'We’re busy right now'],
    [() => { throw named('TypeError'); }, 'Can’t connect'],
  ];
  for (const [answer, title] of cases) {
    let broken = true;
    const { window, rows } = await openPopup({ batch: () => (broken ? answer() : reply(200, { [ID]: ALLOW_WITH_ASSESSMENTS })) });
    const bar = window.document.getElementById('errorBar');
    assert.equal(bar.hidden, false);
    assert.equal(bar.querySelector('h2').textContent, title);
    assert.match(bar.querySelector('p').textContent, /Switches still work\.$/);
    assert.equal(rows()[0].label, 'Couldn’t check now');
    broken = false;
    window.document.getElementById('errorRetry').click();
    await until(() => bar.hidden && rows()[0].label === 'Allowed');
  }
});

test('a scan whose server stays away ends with an answer, a short restart does not', async () => {
  for (const [away, state] of [[3, 'ok'], [Infinity, 'unavailable']]) {
    let asked = 0;
    const worker = startWorker({ timed: true, fetch: async (url) => {
      if (url.endsWith('/trigger')) return reply(200, { status: 'running', attempt_id: 'a1' });
      if (url.includes('/status/')) return ++asked <= away ? reply(502, {}) : reply(200, { status: 'completed' });
      return reply(200, asked > away ? ALLOW_WITH_ASSESSMENTS : { _st: 'not_found' });
    } });
    await worker.ask({ action: 'scanExtension', extensionId: ID });
    assert.equal(worker.store[RECORD_KEY].state, state);
    if (state !== 'ok') assert.equal(asked, 5);
  }
});

test('a scan request says that it comes from the extension', async () => {
  const seen = [];
  const { ask } = startWorker({ fetch: async (url, options) => {
    if (url.endsWith('/trigger')) seen.push(options.headers['X-ES-Client']);
    return reply(200, url.endsWith('/trigger') ? { status: 'completed' } : { _st: 'not_found' });
  } });
  await ask({ action: 'scanExtension', extensionId: ID });
  assert.deepEqual(seen, ['extension']);
});
