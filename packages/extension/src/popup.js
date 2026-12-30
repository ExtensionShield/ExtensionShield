/* ExtensionShield popup
 *
 * What runs where
 *   - On/off, pause, Privacy mode and Remove use chrome.management. Nothing
 *     about them leaves the browser.
 *   - Verdicts come from POST /api/scan/batch-results with the installed IDs.
 *   - A new scan starts only when the user asks for one. The service worker
 *     (background.js) runs it, so it continues after the popup closes, and
 *     writes progress to chrome.storage.local ("es_scan_<rev>_<id>").
 */
(() => {
  'use strict';

  const API = 'https://extensionshield.com';
  const BATCH_LIMIT = 50;
  const CACHE_TTL = 6 * 3600 * 1000;
  const FRESH_TTL = 60 * 60 * 1000;           // younger than this, a result is not asked for again
  const RECHECK_TTL = 60 * 1000;              // "not scanned" and "rescan needed" can change any minute, for example on the website
  const PROGRESS_TTL = 10 * 60 * 1000;
  const SCAN_KEY_PREFIX = 'es_scan_' + ScanDecision.storageRevision + '_';
  const SITE_SCAN_TTL = 15 * 60 * 1000;       // after "Sign in to scan more", the website may finish a scan any moment
  const SITE_SCAN_EVERY = 10 * 1000;          // so an open popup asks this often
  const LAYOUT_KEY = 'es:layout';
  const MODE_KEY = 'es:mode';                 // { name, before: ids that were on, from }
  const KEEP_KEY = 'es:privacy-keep';         // ids that stay on in Privacy mode
  const REFUSED_KEY = 'es:refused';           // { id: version } that Chrome could not turn on
  const PAUSE_SEEN_KEY = 'es:pause-seen';
  const PRIVACY_SEEN_KEY = 'es:privacy-seen';
  const QUEUE_KEY = 'es:queue';               // both written by background.js
  const BATCH_KEY = 'es:batch';
  const SITE_SCAN_KEY = 'es:site-scan';       // { id, t }: they went to the website to scan
  const SELF_ID = chrome.runtime.id;

  const $ = (id) => document.getElementById(id);
  const app = $('app');
  const rowsEl = $('rows');
  const headline = $('headline');
  const input = $('scanUrlInput');

  const state = {
    rows: {},                                 // installed extensions by id
    siteRows: {},                             // extensions looked up on the site
    limits: null,                             // { limit, left, resets, rescans } for today, null when unknown
    queue: [],                                // still to scan, the current one first
    batch: [],                                // the same run with the finished ones
    hasPermission: false,
    layout: 'list',
    mode: { name: 'everyday' },               // what is turned off
    tab: 'everyday',                          // what is shown
    keep: new Set(),
    refused: {},
    switching: false,
    view: 'loading',
    reportId: null,
    reportFrom: 'home',
  };

  /* ═════════ Small helpers ═════════ */

  function el(tag, cls, text) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    if (text != null) node.textContent = text;
    return node;
  }

  const SVG_NS = 'http://www.w3.org/2000/svg';
  function svg(size, box, shapes) {
    const node = document.createElementNS(SVG_NS, 'svg');
    node.setAttribute('viewBox', `0 0 ${box} ${box}`);
    node.setAttribute('width', size);
    node.setAttribute('height', size);
    node.setAttribute('aria-hidden', 'true');
    for (const [tag, attrs] of shapes) {
      const shape = document.createElementNS(SVG_NS, tag);
      for (const [k, v] of Object.entries(attrs)) shape.setAttribute(k, v);
      node.appendChild(shape);
    }
    return node;
  }
  function icon(d, size) {
    const node = svg(size, 24, [['path', { d }]]);
    node.setAttribute('class', 'i');
    return node;
  }

  let toastTimer = null;
  function toast(message) {
    $('toast').hidden = false;                 // first, or screen readers miss the text
    $('toast').textContent = message;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { $('toast').hidden = true; $('toast').textContent = ''; }, 5000);
  }

  const save = (key, value) => chrome.storage.local.set({ [key]: value });

  /* ═════════ Verdicts (ScanDecision in scan-decision.js; tests/extension) ═════════
     Labels come from the served verdict and assessments. Nothing reads a score. */

  const VERDICTS = {
    BLOCK: { label: 'Blocked', cls: 'blocked' },
    NEEDS_REVIEW: { label: 'Needs review', cls: 'review' },
    ALLOW: { label: 'Allowed', cls: 'allowed' },
  };

  const STATUS = {
    checking: ['Checking…', 'Looking it up on extensionshield.com.'],
    queued: ['Waiting', 'You can close this window. The scan keeps going.'],
    scanning: ['Scanning…', 'This can take a few minutes. You can close this window.'],
    not_found: ['Not checked yet', 'We haven’t scanned this one.'],
    failed: ['Couldn’t scan', 'The last scan didn’t finish.'],
    error: ['Couldn’t scan', 'Something went wrong. Try again.'],
    timeout: ['Couldn’t scan', 'The scan took longer than expected.'],
    limit: ['Scan limit reached', 'Try again later.'],
    offline: ['Couldn’t check now', 'Can’t connect. Check your internet and try again.'],
    unavailable: ['Couldn’t check now', 'We’re down right now. We’ll be back soon.'],
    busy: ['Couldn’t check now', 'We’re busy right now. Try again in a minute.'],
    unconfirmed: ['Couldn’t check now', 'We couldn’t confirm the saved result.'],
    local: ['Not from the store', 'This one was loaded from your computer, so there is no store version to check.'],
  };
  const CAN_SCAN = new Set(['not_found', 'failed', 'error', 'timeout']);
  const NO_CONNECTION = new Set(['offline', 'unavailable', 'busy', 'unconfirmed']);
  const IN_PROGRESS = new Set(['checking', 'queued', 'scanning']);

  const verdictOf = (row) => (row && row.decision && VERDICTS[row.decision.verdict] ? row.decision.verdict : null);
  const caveatOf = (row) => ScanDecision.versionCaveat(row.scannedVersion, row.version);

  const OLDER = 'Older result';

  /** { text, cls } under the name. A result for another version never gets a verdict colour. */
  function labelOf(row) {
    if (row.status === 'scanning') return { text: STATUS.scanning[0], cls: 'busy' };
    // The limit is about today, not about this one. The box above the list explains it.
    if (row.status === 'limit') return { text: STATUS.not_found[0], cls: 'plain' };
    if (row.status !== 'ok') return { text: (STATUS[row.status] || STATUS.error)[0], cls: 'plain' };
    const verdict = verdictOf(row);
    if (!verdict) return { text: 'No verdict', cls: 'plain' };
    // A block is never hidden behind another label.
    if (needsRescan(row) && verdict !== 'BLOCK') return { text: OLDER, cls: 'plain' };
    if (!caveatOf(row)) return { text: VERDICTS[verdict].label, cls: VERDICTS[verdict].cls };
    const age = !row.scannedVersion ? 'version unknown' : isOutdated(row) ? 'older' : 'newer';
    return { text: `${VERDICTS[verdict].label} · ${age}`, cls: 'plain' };
  }

  const isOutdated = (row) => row.status === 'ok' && ScanDecision.isOutdated(row.scannedVersion, row.version);
  /** For an older version than the installed one, or the server itself asks for a new scan. */
  const needsRescan = (row) => isOutdated(row) || (row.status === 'ok' && row.decision?.authority === 'rescan_required');

  function needsLook(row) {
    const verdict = row.status === 'ok' ? verdictOf(row) : null;
    return verdict === 'BLOCK' || verdict === 'NEEDS_REVIEW';
  }

  /** What the report says under the verdict. The sentences are the website's. */
  function sentenceOf(row) {
    const verdict = verdictOf(row);
    if (!verdict) return 'We don’t have a public verdict for this one.';
    // The server's own words: "Rescan needed: this report was made before …"
    const asked = row.decision.authority === 'rescan_required' && row.decision.reasons[0]?.match(/^Rescan needed: (.)(.*)$/);
    if (asked && verdict !== 'BLOCK') return asked[1].toUpperCase() + asked[2];
    const caveat = caveatOf(row);
    if (isOutdated(row) && verdict !== 'BLOCK') return `Version ${row.scannedVersion} was marked ${VERDICTS[verdict].label}. You have ${row.version}.`;
    if (caveat) {
      return row.scannedVersion
        ? `This result is for version ${row.scannedVersion}. You have ${row.version}.`
        : `We don’t know which version this result is for. You have ${row.version}.`;
    }
    if (verdict === 'BLOCK') return 'A finding blocks this extension on its own.';
    if (row.decision.authority === 'rescan_required') return 'This result comes from an older scanner version, so it needs review.';
    if (verdict === 'ALLOW') return 'Nothing that needs review was found in the checks performed.';
    const checks = Object.values(row.assessments || {});
    if (checks.length && !checks.some((c) => c.level === 'concern' || c.level === 'violation')
      && checks.some((c) => c.coverage !== 'complete')) {
      return 'This scan couldn’t confirm full coverage, so it needs review.';
    }
    return 'Some findings need a human review.';
  }

  const QUESTIONS = [
    ['security', 'What could the code do?'],
    ['privacy', 'What can it access?'],
    ['governance', 'Does it match what the developer says?'],
  ];

  /** "Nothing found" is only claimed for a dimension that was fully analyzed. */
  function answerOf(assessment) {
    if (assessment.level === 'none') {
      if (assessment.coverage === 'complete') return ['Nothing found', 's-ok'];
      return [assessment.coverage === 'partial' ? 'Partly analyzed' : 'Not analyzed', ''];
    }
    if (assessment.level === 'note') return ['Note', ''];
    if (assessment.level === 'concern') return ['Concern', 's-warn'];
    return ['Violation', 's-high'];
  }

  /* ═════════ Row models ═════════ */

  const extractName = (p) => (p && (p.extension_name
    || (p.metadata && (p.metadata.title || p.metadata.name))
    || (p.manifest && p.manifest.name))) || null;

  const reportUrl = (id) => API + '/scan/results/' + encodeURIComponent(id);

  /** The result part of a row, from an API payload. This is also what the cache keeps. */
  function resultFromPayload(payload) {
    const status = String(payload.status || '').toLowerCase();
    const result = resultFromProjection(ScanDecision.read(payload));
    // The API also gives a failed scan a verdict ("rescan needed"), but there is no report behind it.
    if ((status === 'failed' || status === 'error') && verdictOf(result) !== 'BLOCK') result.status = 'failed';
    return result;
  }

  function resultFromProjection(p) {
    return {
      status: 'ok',
      decision: p.decision,
      coverage: p.coverage,
      scannedVersion: p.scannedVersion,
      assessments: p.assessments,
    };
  }

  function iconUrlOf(ext) {
    const icons = (ext.icons || []).filter((i) => i && i.url).sort((a, b) => a.size - b.size);
    const best = icons.find((i) => i.size >= 96) || icons[icons.length - 1];
    // Chrome serves a grey icon for an extension that is off. The popup greys it itself.
    return best ? best.url.replace(/[?&]grayscale=true$/, '') : null;
  }

  /** The part of a row that Chrome knows. */
  function localPart(ext) {
    return {
      id: ext.id,
      name: ext.name || ext.id,
      version: ext.version || '',
      enabled: !!ext.enabled,
      locked: ext.enabled ? ext.mayDisable === false : ext.mayEnable === false,
      removable: ext.mayDisable !== false,
      iconUrl: iconUrlOf(ext),
      optionsUrl: ext.optionsUrl || null,
      fromStore: isFromStore(ext),
      installed: true,
    };
  }

  const isLocalCopy = (ext) => ext.installType === 'development';
  const isFromStore = (ext) => !isLocalCopy(ext) && (!ext.updateUrl || ext.updateUrl.startsWith('https://clients2.google.com/'));

  /* ═════════ Extensions whose files are gone ═════════
     Chrome doesn't say that an extension is damaged. It does draw its own default
     icon when it can't find the icon file, so that is compared here. */

  async function pixels(url) {
    const img = new Image();
    img.src = url;
    await img.decode();
    const canvas = document.createElement('canvas');
    canvas.width = canvas.height = 16;
    const ctx = canvas.getContext('2d', { willReadFrequently: true });
    ctx.drawImage(img, 0, 0, 16, 16);
    return ctx.getImageData(0, 0, 16, 16).data;
  }

  async function filesMissing(ext) {
    const icons = (ext.icons || []).filter((i) => i && i.url);
    if (ext.enabled || !icons.length || isLocalCopy(ext)) return false;
    // A size the extension doesn't have always gives the default icon.
    const other = [128, 64, 48, 32, 256].find((size) => !icons.some((i) => i.size === size));
    if (!other) return false;
    try {
      const plain = await pixels(icons[0].url.replace(/\/\d+\/0(?=\?|$)/, `/${other}/0`));
      const all = await Promise.all(icons.map((i) => pixels(i.url)));
      return all.every((own) => own.reduce((sum, v, i) => sum + Math.abs(v - plain[i]), 0) / own.length < 6);
    } catch {
      return false;
    }
  }

  /* ═════════ Which extensions can read every site ═════════
     Chrome's own permission warnings also cover page scripts and debugger
     access, which hostPermissions leaves out. The warning text is translated,
     so it is compared with the warning Chrome gives for a sample manifest. */

  const EVERY_SITE = /^(?:<all_urls>|(?:\*|https?):\/\/\*(?:\.[a-z]{2,})?\/)/i;
  let everySiteWarnings = null;

  function sampleWarnings() {
    everySiteWarnings ??= chrome.management.getPermissionWarningsByManifest(JSON.stringify({
      manifest_version: 3, name: 'sample', version: '1', host_permissions: ['<all_urls>'],
    })).catch(() => []);
    return everySiteWarnings;
  }

  /** What Chrome says an extension can do, in Chrome's own words. */
  async function accessOf(ext) {
    const [sample, permissions, missing] = await Promise.all([
      sampleWarnings(), chrome.management.getPermissionWarningsById(ext.id).catch(() => null), filesMissing(ext),
    ]);
    const everySite = (ext.hostPermissions || []).some((h) => EVERY_SITE.test(h))
      || (permissions || []).some((w) => sample.includes(w));
    return { everySite, permissions, missing };
  }

  /* ═════════ Storage and API ═════════ */

  const cacheKey = (row) => `es:${ScanDecision.storageRevision}:${row.id}:${row.version}`;

  const scansOnSite = () => Date.now() - (state.siteScan?.t || 0) < SITE_SCAN_TTL;
  function goesToSite(id) {
    state.siteScan = { id, t: Date.now() };
    save(SITE_SCAN_KEY, state.siteScan);
    watchSite();
  }
  $('scanSignIn').addEventListener('click', () => goesToSite(null));

  /** The website can't tell the extension that a scan is done, so an open popup asks for a while. */
  let siteTimer;
  function watchSite() {
    clearTimeout(siteTimer);
    if (scansOnSite()) siteTimer = setTimeout(() => { askSite(); watchSite(); }, SITE_SCAN_EVERY);
  }
  function askSite() {
    if (state.queue.length || state.switching) return;
    const rows = Object.values(state.rows).filter(maybeScannedOnSite);
    if (rows.length) lookUp(rows, loadCount, true);
  }
  const maybeScannedOnSite = (row) => row.status === 'not_found' || row.status === 'limit' || (row.id === state.siteScan?.id && needsRescan(row));

  async function readCache(rows) {
    const found = await chrome.storage.local.get(rows.map(cacheKey));
    const out = {};
    for (const row of rows) {
      const hit = found[cacheKey(row)];
      if (hit?.none) {
        if (Date.now() - hit.t < FRESH_TTL) out[row.id] = { result: { status: 'not_found', asked: hit.t }, fresh: !scansOnSite() && Date.now() - hit.t < RECHECK_TTL, none: hit.t };
      } else if (hit && hit.t && Date.now() - hit.t < CACHE_TTL && ScanDecision.hasDecisionProjection(hit.d)) {
        out[row.id] = { result: { ...resultFromProjection(hit.d), asked: hit.t }, fresh: Date.now() - hit.t < FRESH_TTL };
      }
    }
    return out;
  }

  function writeCache(row) {
    row.asked = Date.now();
    save(cacheKey(row), { t: Date.now(), ...(row.status === 'not_found' ? { none: true } : { d: resultFromProjection(row) }) });
  }

  async function readScanRecords(ids) {
    const found = await chrome.storage.local.get(ids.map((id) => SCAN_KEY_PREFIX + id));
    return Object.fromEntries(ids.map((id) => [id, found[SCAN_KEY_PREFIX + id]]));
  }

  /** One request to the site. A server that never answers counts as down, not as "Checking…" forever. */
  const ask15s = (path, options) => fetch(API + path, { signal: AbortSignal.timeout(15000), ...options });
  const refusalOf = (res) => ({ _st: res.status === 429 ? 'busy' : 'unavailable' });
  /** No answer in time, or an error page instead of data: we are down. Anything else: no connection. */
  const failureOf = (e) => ({ _st: ['TimeoutError', 'SyntaxError'].includes(e?.name) ? 'unavailable' : 'offline' });

  async function fetchBatchResults(ids) {
    const parts = [];
    for (let i = 0; i < ids.length; i += BATCH_LIMIT) {
      parts.push(ask15s('/api/scan/batch-results', {
        method: 'POST',
        cache: 'no-store',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ extension_ids: ids.slice(i, i + BATCH_LIMIT) }),
      }).then((res) => {
        if (res.ok) return res.json();
        return refusalOf(res);
      }));
    }
    try {
      const done = await Promise.all(parts);
      return done.find((p) => p._st) || Object.assign({}, ...done);
    } catch (e) {
      return failureOf(e);
    }
  }

  async function fetchResults(id) {
    try {
      const res = await ask15s('/api/scan/results/' + encodeURIComponent(id), {
        headers: { 'X-Prefer-Soft-NotFound': 'true' },
      });
      if (res.status === 404) return { _st: 'not_found' };
      if (!res.ok) return refusalOf(res);
      return await res.json();
    } catch (e) {
      return failureOf(e);
    }
  }

  /** How many new scans are left today. Asking is free and starts nothing. */
  async function readScansLeft() {
    const res = await ask15s('/api/limits/deep-scan', { cache: 'no-store', headers: { 'X-ES-Client': 'extension' } }).catch(() => null);
    const body = res?.ok ? await res.json().catch(() => null) : null;
    const left = body?.remaining;
    state.limits = Number.isInteger(left) && left >= 0
      ? { left, limit: body.limit, resets: Date.parse(body.reset_at) } : { left: null };
    // The server says so once it can scan an older result again.
    state.limits.rescans = body?.rescans === true;
    render();
  }
  const scansLeft = () => state.limits?.left ?? null;
  function askScansLeft() {
    const row = reportRow();
    if (state.view === 'report' && !state.limits && row && (row.status === 'not_found' || needsRescan(row))) readScansLeft();
  }

  async function searchScans(query) {
    try {
      const res = await ask15s('/api/recent?limit=6&search=' + encodeURIComponent(query));
      if (!res.ok) return refusalOf(res);
      const body = await res.json();
      return Array.isArray(body) ? body : (body.recent || []);
    } catch (e) {
      return failureOf(e);
    }
  }

  const sendToBackground = (message) => chrome.runtime.sendMessage(message).catch(() => null);

  /* ═════════ Views ═════════ */

  function show(view) {
    state.view = view;
    app.setAttribute('data-view', view);
    for (const id of ['onboarding', 'home', 'search', 'report']) $(id).hidden = id !== view;
    $('topBar').hidden = view === 'search' || view === 'report';
    $('viewSwitch').hidden = view !== 'home';
    closeMenu();
  }

  /* ═════════ Rows: one look, painted in place so switches can animate ═════════ */

  const siteIcon = (id) => API + '/api/scan/icon/' + encodeURIComponent(id);

  function iconNode(row) {
    const letter = () => {
      const node = el('span', 'ext-icon ext-letter', String(row.name || '?').trim().charAt(0).toUpperCase());
      node.setAttribute('aria-hidden', 'true');
      return node;
    };
    // Its own icon file may be gone too, so ask our site for the one it scanned.
    const src = needsRepair(row) ? (row.fromStore ? siteIcon(row.id) : null) : row.iconUrl;
    if (!src) return letter();
    const img = el('img', 'ext-icon');
    img.loading = 'lazy';                      // nothing is asked for while the group is closed
    img.src = src;
    img.alt = '';
    img.addEventListener('error', () => img.replaceWith(letter()));
    return img;
  }

  function switchNode(row) {
    const node = el('button', 'switch');
    node.type = 'button';
    node.setAttribute('role', 'switch');
    node.addEventListener('click', () => toggle(row.id));
    return node;
  }

  function repairNode(row) {
    const node = el('span', 'repair-btn');
    const repair = el('button', null, 'Repair');
    repair.type = 'button';
    repair.dataset.focus = 'switch';
    repair.setAttribute('aria-label', `Repair ${row.name} on Chrome’s page`);
    repair.title = 'Open Chrome’s page to repair it';
    repair.addEventListener('click', () => openChromePage(row.id));
    node.append(repair);
    if (row.fromStore) {
      const store = el('a');
      store.href = 'https://chromewebstore.google.com/detail/' + encodeURIComponent(row.id);
      store.target = '_blank';
      store.rel = 'noopener noreferrer';
      store.dataset.focus = 'store';
      store.setAttribute('aria-label', `${row.name} in the Chrome Web Store`);
      store.title = 'Open the Chrome Web Store';
      store.append(icon('M8 16 16.5 7.5M9.5 7.5h7v7', 15));
      node.append(store);
    }
    return node;
  }

  function paintSwitch(node, row) {
    node.setAttribute('aria-checked', String(row.enabled));
    node.setAttribute('aria-label', row.name);
    node.disabled = row.locked;
    node.title = row.locked ? `Chrome doesn’t let you turn this one ${row.enabled ? 'off' : 'on'}` : '';
  }

  const onPrivacyTab = () => state.tab === 'privacy' && state.mode.name !== 'paused';
  /** How many Privacy mode is keeping off right now. */
  const privacyOff = () => (state.mode.name !== 'privacy' ? 0
    : Object.values(state.rows).filter((r) => r.everySite && !r.enabled && state.mode.before.includes(r.id)).length);

  /** Privacy mode leaves this one on: the user keeps it, or Chrome doesn't let it be turned off. */
  const staysOn = (row) => row.enabled && (row.locked || state.keep.has(row.id));

  function sublineOf(row) {
    // Everything on the Privacy tab can read every site, so only the exceptions say something.
    if (onPrivacyTab() && state.view !== 'search') return { text: staysOn(row) ? 'Stays on' : '', cls: 'access' };
    return labelOf(row);
  }

  function buildRow(row) {
    const li = el('li');
    const node = el('div', 'ext-row');
    node.dataset.id = row.id;
    const main = el('button', 'row-main');
    main.type = 'button';
    const text = el('span', 'row-text');
    text.append(el('span', 'row-name'), el('span', 'verdict'));
    main.append(iconNode(row), text);
    main.addEventListener('click', () => openReport(row.id));
    node.append(main);
    if (row.installed) {
      node.append(needsRepair(row) ? repairNode(row) : switchNode(row));
      li.dataset.repair = String(needsRepair(row));
      node.addEventListener('contextmenu', (e) => openMenu(e, row.id));
    }
    li.append(node);
    paintRow(li, row);
    return li;
  }

  function paintRow(li, row) {
    const node = li.firstChild;
    const name = node.querySelector('.row-name');
    const sub = node.querySelector('.verdict');
    const line = sublineOf(row);
    name.textContent = row.name;
    name.title = row.name;
    sub.textContent = line.text;
    sub.hidden = !line.text;
    sub.className = 'verdict v-' + line.cls;
    sub.title = row.status === 'ok' && caveatOf(row) ? sentenceOf(row) : '';
    node.classList.toggle('is-off', row.enabled === false);
    const sw = node.querySelector('.switch');
    if (sw) paintSwitch(sw, row);
  }

  function rank(row) {
    if (onPrivacyTab()) return 0;
    const { cls } = labelOf(row);
    if (cls === 'blocked' || (row.status === 'ok' && verdictOf(row) === 'BLOCK')) return 0;
    if (cls === 'review') return 1;
    if (needsLook(row) || needsRescan(row)) return 2;
    if (row.status === 'scanning') return 2.1;
    if (row.status === 'queued') return 2.2;
    return cls === 'allowed' ? 4 : 3;
  }

  const sortedRows = () => Object.values(state.rows)
    .sort((a, b) => rank(a) - rank(b) || a.name.localeCompare(b.name));

  // It is the last thing on the page, so what opens would be out of sight.
  $('repair').addEventListener('toggle', () => { if ($('repair').open) $('repair').scrollIntoView?.({ block: 'nearest' }); });

  const listNodes = new Map();               // id → li
  function renderList() {
    for (const [id, li] of listNodes) {
      if (!state.rows[id]) { li.remove(); listNodes.delete(id); }
    }
    const place = (list, rows) => rows.forEach((row, i) => {
      let li = listNodes.get(row.id);
      if (li && li.dataset.repair === String(needsRepair(row))) paintRow(li, row);
      else {
        li?.remove();
        li = buildRow(row);
        listNodes.set(row.id, li);
      }
      if (list.children[i] !== li) list.insertBefore(li, list.children[i] || null);
    });
    const only = onPrivacyTab();
    const rows = sortedRows();
    const broken = rows.filter(needsRepair);
    const shown = rows.filter((r) => !needsRepair(r) && (!only || r.everySite));
    place(rowsEl, shown);
    while (rowsEl.children.length > shown.length) rowsEl.lastElementChild.remove();
    rowsEl.classList.toggle('is-access', only);
    rowsEl.setAttribute('aria-label', only ? 'Extensions that can read every site' : 'Installed extensions');
    place($('repairRows'), broken);
    $('repair').hidden = !broken.length;
    $('repairTitle').textContent = broken.length === 1 ? '1 needs repair' : `${broken.length} need repair`;
  }

  function headlineText(rows) {
    if (state.mode.name === 'paused') {
      const on = rows.filter((r) => r.enabled).length;
      return on ? `Paused, ${on} on` : 'All paused';
    }
    if (onPrivacyTab()) {
      if (privacyOff()) return `${privacyOff()} off for now`;
      return `${rows.filter((r) => r.everySite && r.enabled).length || 'None'} can read every site`;
    }
    if (privacyOff()) return 'Privacy mode is on';
    const look = rows.filter(needsLook).length;
    if (look) return look === 1 ? '1 needs a look' : `${look} need a look`;
    if (rows.some((r) => r.status === 'checking')) return 'Checking…';
    const open = rows.filter((r) => r.status !== 'local' && labelOf(r).cls !== 'allowed');
    if (!open.length) return rows.length ? 'Nothing needs a look' : 'Your extensions';
    if (open.every((r) => NO_CONNECTION.has(r.status))) return 'Can’t check right now';
    return `${open.length} without a result`;
  }

  function modeNote(rows) {
    const off = privacyOff();
    // A page that is already open keeps running an extension's script until it is reloaded.
    if (onPrivacyTab() && off) return 'Reload pages you had open.';
    if (off) return `${off} off for now`;
    return onPrivacyTab() && rows.some((r) => r.everySite && r.enabled) ? 'Turn off before you bank or pay.' : '';
  }

  function render() {
    const rows = Object.values(state.rows);
    const { name } = state.mode;
    const text = headlineText(rows);
    if (headline.textContent !== text) headline.textContent = text;
    const paused = name === 'paused';
    const off = privacyOff();
    $('lead').classList.toggle('is-quiet', !paused && !off && !onPrivacyTab());
    const choices = privacyChoices();
    const count = choices.filter((r) => r.enabled && !state.keep.has(r.id)).length;
    $('chooseBtn').hidden = !onPrivacyTab() || !choices.length;
    const bulk = $('bulkBtn');
    bulk.hidden = !off && $('chooseBtn').hidden;
    bulk.textContent = off ? 'Turn back on' : count ? `Turn off ${count}` : 'Turn off';
    bulk.disabled = !off && !count;
    bulk.classList.toggle('is-main', !off);
    const note = modeNote(rows);
    $('modeNote').textContent = note;
    $('modeNote').hidden = !note;

    const pause = $('pauseBtn');
    pause.classList.toggle('is-paused', paused);
    $('pauseText').textContent = paused ? 'Resume' : 'Pause all';
    $('everydayBtn').setAttribute('aria-pressed', String(!paused && !onPrivacyTab()));
    $('privacyBtn').setAttribute('aria-pressed', String(onPrivacyTab()));
    for (const id of ['pauseBtn', 'everydayBtn', 'privacyBtn']) $(id).disabled = !rows.length;

    $('viewList').setAttribute('aria-pressed', String(state.layout === 'list'));
    $('viewGrid').setAttribute('aria-pressed', String(state.layout === 'grid'));
    $('emptyState').hidden = rows.length !== 0;
    renderScanBox();
    renderList();
    if (state.view === 'report') renderReport();
    if (state.view === 'search') renderMatches();
  }

  /** We asked for a scan, but the site was busy or out of reach. */
  const wasMissed = (row) => !!row.missed && NO_CONNECTION.has(row.status);
  /** In our list, in the store, and never scanned. */
  const unscanned = () => sortedRows().filter((r) => (r.status === 'not_found' || r.status === 'limit' || wasMissed(r)) && r.fromStore && !needsRepair(r));
  /** "5:00 PM", or "5:00 PM tomorrow". The daily limit resets within 24 hours. */
  function timeOf(t) {
    const time = new Date(t).toLocaleTimeString([], { hour: 'numeric', minute: '2-digit' });
    return new Date(t).toDateString() === new Date().toDateString() ? time : `${time} tomorrow`;
  }

  /** One box above the list. It never covers the list, also not while a scan runs. */
  function renderScanBox() {
    const open = unscanned();
    const [now] = state.queue;
    const box = $('scanBox');
    box.hidden = state.mode.name !== 'everyday' || onPrivacyTab() || !(now || (open.length && $('errorBar').hidden));
    if (box.hidden) return;
    const set = (id, text) => { if ($(id).textContent !== text) $(id).textContent = text; };
    const [row] = now ? rowsWithId(now) : [];
    const total = Math.max(state.batch.length, state.queue.length);
    const done = total - state.queue.length;
    const left = scansLeft();
    let title = open.length === 1 ? `${open[0].name} is not checked yet` : `${open.length} not checked yet`;
    let note;
    if (now) {
      const waiting = row?.status === 'queued' && row.message;
      if (waiting) title = done ? `${done} of ${total} done` : 'Waiting to scan';
      else title = total > 1 ? `Scanning ${done + 1} of ${total}` : `Scanning ${row?.name || '1 extension'}`;
      note = waiting || 'You can close this window. It keeps going.';
    } else if (left !== 0 && open.some(wasMissed)) {
      note = STATUS[open.find(wasMissed).status][1];
    } else if (!state.limits) note = 'Checking how many you can scan today…';
    else if (left === null) note = open.length === 1 ? 'Open it to scan it.' : 'Open one to scan it.';
    else if (left >= open.length) note = open.length === 1 ? 'You can scan it now.' : 'You can scan all of them today.';
    else if (left) note = `You can scan ${left} today. You choose which.`;
    else {
      const used = `${state.limits.limit === 1 ? '1 scan' : `${state.limits.limit} scans`} used today.`;
      // Without a time, the server's own words when it refused a scan.
      note = state.limits.resets > Date.now() ? `${used} More after ${timeOf(state.limits.resets)}.` : open.find((r) => r.said)?.said || used;
    }
    set('scanTitle', title);
    set('scanNote', note);
    $('scanChoose').hidden = !!now || !left;
    $('scanSignIn').hidden = !!now || left !== 0;
    const steps = $('scanSteps');
    steps.hidden = !now;
    if (now && steps.dataset.at !== `${done}/${total}`) {
      steps.dataset.at = `${done}/${total}`;
      steps.replaceChildren(...Array.from({ length: Math.min(total, 20) }, (_, i) => el('i', i < done ? 'is-done' : i === done ? 'is-now' : '')));
    }
  }

  async function chooseScans() {
    const list = unscanned();
    const max = Math.min(scansLeft() || 0, list.length);
    if (!max) return;
    const { resets } = state.limits;
    const ids = await ask({
      title: max === list.length ? 'Choose what to scan' : `Choose ${max === 1 ? '1' : `up to ${max}`} to scan`,
      text: max < list.length && resets > Date.now() ? `You can scan more after ${timeOf(resets)}.` : 'They are scanned one at a time.',
      ok: 'Scan',
      scan: list,
      max,
    });
    if (ids && ids.length) requestScans(ids);
  }
  $('scanChoose').addEventListener('click', chooseScans);

  /** The grid is a wider window with the same rows drawn as cards (popup.css). */
  function setLayout(layout) {
    state.layout = layout;
    document.documentElement.classList.toggle('is-wide', layout === 'grid');
    localStorage.setItem(LAYOUT_KEY, layout);
  }
  function chooseLayout(layout) {
    setLayout(layout);
    render();
  }
  $('viewList').addEventListener('click', () => chooseLayout('list'));
  $('viewGrid').addEventListener('click', () => chooseLayout('grid'));

  /** What went wrong in bold, then what still works. */
  const TROUBLE = {
    offline: ['Can’t connect', 'Check your internet. Switches still work.'],
    unavailable: ['We’re down right now', 'We’ll be back soon. Switches still work.'],
    busy: ['We’re busy right now', 'Try again in a minute. Switches still work.'],
  };
  function showError(title = '', note = '') {
    $('errorTitle').textContent = title;
    $('errorText').textContent = note;
    $('errorBar').hidden = !title;
  }
  $('errorRetry').addEventListener('click', () => load());
  window.addEventListener('online', () => { if (!$('errorBar').hidden) load(); });

  /* ═════════ On, off and remove ═════════ */

  async function setEnabled(id, on) {
    try {
      await chrome.management.setEnabled(id, on);
      // Chrome can refuse without an error, for example when the files are damaged.
      return (await chrome.management.get(id)).enabled === on;
    } catch {
      return false;
    }
  }

  const inFlight = new Set();
  async function toggle(id) {
    const row = state.rows[id];
    if (!row || inFlight.has(id) || state.switching) return;
    if (row.locked) return toast(`Chrome doesn’t let you turn ${row.name} ${row.enabled ? 'off' : 'on'}.`);
    const on = !row.enabled;
    inFlight.add(id);
    row.enabled = on;
    render();
    const ok = await setEnabled(id, on);
    inFlight.delete(id);
    if (!ok) {
      row.enabled = !on;
      if (on) explainStillOff(row); else toast(`${row.name} is still on.`);
    } else if (state.mode.name === 'privacy' && row.everySite) {
      // The choice made in Privacy mode is remembered for next time.
      if (on) state.keep.add(id); else state.keep.delete(id);
      save(KEEP_KEY, [...state.keep]);
    } else if (!on && state.mode.name === 'privacy' && (state.mode.before || []).includes(id)) {
      // Turned off by hand in Privacy mode, so leaving the mode doesn't turn it back on.
      state.mode.before = state.mode.before.filter((x) => x !== id);
      save(MODE_KEY, state.mode);
    }
    render();
  }

  /** Off, and Chrome can't turn it on: it needs Chrome's Repair. */
  const needsRepair = (row) => !!row.installed && !row.enabled && (row.missing || state.refused[row.id] === row.version);
  const openChromePage = (id) => chrome.tabs.create({ url: 'chrome://extensions/?id=' + id });

  function setRefused(id, version) {
    if ((state.refused[id] || null) === version) return;
    if (version) state.refused[id] = version; else delete state.refused[id];
    save(REFUSED_KEY, state.refused);
  }

  /** Chrome doesn't say why it refused. Damaged files are the usual cause, and only
      Chrome's own page can repair them. */
  async function explainStillOff(row) {
    const ext = await chrome.management.get(row.id).catch(() => null);
    if (!ext || ext.disabledReason === 'permissions_increase') return toast(`${row.name} is still off.`);
    setRefused(row.id, row.version);
    $('repair').open = true;                   // it moves there, so show where it went
    render();
    const answer = await ask({
      title: `Chrome couldn’t turn on ${row.name}`,
      // Chrome's own words, so both places say the same.
      text: 'This extension may have been corrupted. If Chrome’s page for it shows Repair, press it.',
      ok: 'Open Chrome’s page',
    });
    if (answer) return openChromePage(row.id);
    if (state.view === 'home') $('repairRows').querySelector(`[data-id="${row.id}"] .repair-btn button`)?.focus();
  }

  async function remove(id) {
    try {
      await chrome.management.uninstall(id, { showConfirmDialog: true });
    } catch {
      return;                                // the user cancelled Chrome's own question
    }
    forget(id);
  }

  function forget(id) {
    if (!state.rows[id]) return;
    delete state.rows[id];
    setRefused(id, null);
    if (state.view === 'report' && state.reportId === id) closeReport();
    render();
  }

  /* ═════════ Modes ═════════
     Everyday is whatever is on. Pausing or Privacy first saves what was on, so
     going back restores exactly that, also after the popup or Chrome closes. */

  async function enterMode(name) {
    // Privacy can be applied again, with another choice.
    if (state.switching || (state.mode.name === name && name !== 'privacy')) return;
    state.switching = true;
    try {
      const exts = await getInstalled();
      exts.forEach(mergeLocal);
      await readAccess(exts);
      const rows = Object.values(state.rows);
      const before = state.mode.before || rows.filter((r) => r.enabled).map((r) => r.id);
      const staysOff = (row) => name === 'paused' || (name === 'privacy' && row.everySite && !state.keep.has(row.id));

      const turnOff = name === 'everyday' ? [] : rows.filter((r) => r.enabled && !r.locked && staysOff(r));
      const turnOn = rows.filter((r) => !r.enabled && !r.locked && before.includes(r.id) && !staysOff(r));
      const next = name === 'everyday' ? { name } : { name, before };
      if (name === 'paused') next.from = state.mode.name;

      // Saved before anything is turned off, and cleared only after everything is back on.
      if (name !== 'everyday') await save(MODE_KEY, next);
      state.mode = next;
      turnOff.forEach((r) => { r.enabled = false; });
      turnOn.forEach((r) => { r.enabled = true; });
      render();

      const stuck = [];
      await Promise.all([...turnOff, ...turnOn].map(async (r) => {
        const on = r.enabled;
        if (!(await setEnabled(r.id, on))) { stuck.push(r); r.enabled = !on; }
      }));
      if (name === 'everyday') await save(MODE_KEY, next);
      if (stuck.length) {
        toast(stuck.length === 1 ? `${stuck[0].name} is still ${stuck[0].enabled ? 'on' : 'off'}.`
          : `${stuck.length} extensions didn’t change.`);
      }
    } finally {
      state.switching = false;
      render();
    }
  }

  async function pauseOrResume() {
    if (state.mode.name === 'paused') return enterMode(state.mode.from === 'privacy' ? 'privacy' : 'everyday');
    const seen = await chrome.storage.local.get(PAUSE_SEEN_KEY);
    if (!seen[PAUSE_SEEN_KEY]) {
      const ok = await ask({
        title: 'Pause all extensions?',
        text: 'This also turns off ad blockers and password managers. ExtensionShield stays on.',
        ok: 'Pause all',
      });
      if (!ok) return;
      save(PAUSE_SEEN_KEY, true);
    }
    return enterMode('paused');
  }

  /** What Privacy mode can turn off: anything that reads every site and is on, or was before. */
  const privacyChoices = () => sortedRows().filter((r) => r.everySite && !r.locked
    && (r.enabled || (state.mode.before || []).includes(r.id)));

  async function choosePrivacy() {
    const exts = await getInstalled();
    exts.forEach(mergeLocal);
    await readAccess(exts);
    const turnOff = privacyChoices();
    if (!turnOff.length) return render();
    const ok = await ask({
      title: 'Choose what to turn off',
      text: 'These can read every site you open. We advise turning them off before you bank or pay.',
      ok: 'Turn off',
      turnOff,
    });
    if (!ok) return;
    save(PRIVACY_SEEN_KEY, true);
    save(KEEP_KEY, [...state.keep]);
    return enterMode('privacy');
  }

  async function turnOffOrBackOn() {
    if (privacyOff()) return enterMode('everyday');
    // The first time it shows what it will do. After that the choice is reused.
    const seen = await chrome.storage.local.get(PRIVACY_SEEN_KEY);
    return seen[PRIVACY_SEEN_KEY] ? enterMode('privacy') : choosePrivacy();
  }

  /** Everyday and Privacy only change what is shown. Only the buttons inside turn things on or off. */
  function openTab(tab) {
    state.tab = tab;
    $('listScroll').scrollTop = 0;
    return state.mode.name === 'paused' ? pauseOrResume() : render();
  }

  $('pauseBtn').addEventListener('click', pauseOrResume);
  $('privacyBtn').addEventListener('click', () => openTab('privacy'));
  $('everydayBtn').addEventListener('click', () => openTab('everyday'));
  $('chooseBtn').addEventListener('click', choosePrivacy);
  $('bulkBtn').addEventListener('click', turnOffOrBackOn);

  const tickBoxes = () => [...$('sheetList').querySelectorAll('input')];
  function countTicks() {
    const boxes = tickBoxes();
    const ticked = boxes.filter((b) => b.checked).length;
    const { max } = $('sheet');
    if (max) {
      boxes.forEach((b) => { b.disabled = max > 1 && ticked >= max && !b.checked; });
      $('sheetOk').textContent = ticked ? `Scan ${ticked}` : 'Scan';
      $('sheetOk').disabled = !ticked;
      return;
    }
    $('allBox').checked = ticked === boxes.length;
    $('allBox').indeterminate = ticked > 0 && ticked < boxes.length;
    $('sheetOk').textContent = ticked ? `Turn off ${ticked}` : 'Turn off';
    $('sheetOk').disabled = !ticked;
  }
  $('sheetList').addEventListener('change', (e) => {
    // With one scan left, another tick moves the choice.
    if ($('sheet').max === 1 && e.target.checked) tickBoxes().forEach((b) => { b.checked = b === e.target; });
    countTicks();
  });
  $('allBox').addEventListener('change', () => {
    tickBoxes().forEach((b) => { b.checked = $('allBox').checked; });
    countTicks();
  });

  /** A question at the bottom of the popup. Resolves to true when the user agrees,
      or to the ticked ids when it asks what to scan. */
  function ask({ title, text, ok, turnOff, scan, max }) {
    const sheet = $('sheet');
    const choices = turnOff || scan;
    sheet.max = scan ? max : 0;
    const list = $('sheetList');
    $('sheetTitle').textContent = title;
    $('sheetText').textContent = text;
    $('sheetOk').textContent = ok;
    $('sheetOk').disabled = false;
    $('sheetAll').hidden = !turnOff;
    list.hidden = !choices;
    list.replaceChildren(...(choices || []).map((row) => {
      const li = el('li');
      const label = el('label');
      const box = el('input');
      box.type = 'checkbox';
      box.value = row.id;
      box.checked = !!turnOff && !state.keep.has(row.id);
      label.append(iconNode(row), el('span', 'row-name', row.name), box);
      li.append(label);
      return li;
    }));
    if (choices) countTicks();
    return new Promise((resolve) => {
      sheet.returnValue = '';
      sheet.onclose = () => {
        const agreed = sheet.returnValue === 'ok';
        if (agreed && turnOff) {
          for (const box of tickBoxes()) {
            if (box.checked) state.keep.delete(box.value); else state.keep.add(box.value);
          }
        }
        resolve(agreed && scan ? tickBoxes().filter((b) => b.checked).map((b) => b.value) : agreed);
      };
      sheet.showModal();
      list.scrollTop = 0;
      (scan ? tickBoxes()[0] : $('sheetOk')).focus();
    });
  }
  $('sheetOk').addEventListener('click', () => $('sheet').close('ok'));
  $('sheetCancel').addEventListener('click', () => $('sheet').close(''));
  $('sheet').addEventListener('click', (e) => { if (e.target === $('sheet')) $('sheet').close(''); });

  /* ═════════ Menu (right-click, or the dots in the report) ═════════ */

  let menuOpener = null;
  function openMenu(event, id) {
    event.preventDefault();
    const row = state.rows[id];
    if (!row) return;
    const menu = $('menu');
    const item = (label, run) => {
      const b = el('button', null, label);
      b.type = 'button';
      b.setAttribute('role', 'menuitem');
      b.addEventListener('click', () => { closeMenu(); run(); });
      return b;
    };
    menu.replaceChildren();
    if (state.view !== 'report') {
      const line = labelOf(row);
      menu.append(el('strong', null, row.name), el('small', 'verdict v-' + line.cls, line.text));
      menu.append(item('See why', () => openReport(id)));
    }
    if (row.optionsUrl && row.enabled) menu.append(item('Options', () => chrome.tabs.create({ url: row.optionsUrl })));
    if (row.removable) menu.append(item('Remove', () => remove(id)));
    if (!menu.querySelector('button')) return;

    menuOpener = document.activeElement;
    menu.hidden = false;
    const box = event.currentTarget.getBoundingClientRect();
    const x = event.clientX || box.left;     // 0 when opened from the keyboard
    const y = event.clientY || box.bottom;
    menu.style.left = Math.max(8, Math.min(x, innerWidth - menu.offsetWidth - 8)) + 'px';
    menu.style.top = Math.max(8, Math.min(y, innerHeight - menu.offsetHeight - 8)) + 'px';
    menu.querySelector('button').focus();
  }

  function closeMenu() {
    if ($('menu').hidden) return;
    $('menu').hidden = true;
    if (menuOpener && menuOpener.isConnected) menuOpener.focus();
  }

  document.addEventListener('pointerdown', (e) => { if (!$('menu').contains(e.target)) closeMenu(); });
  document.addEventListener('keydown', (e) => {
    if (!$('menu').hidden && (e.key === 'ArrowDown' || e.key === 'ArrowUp')) {
      e.preventDefault();
      const items = [...$('menu').querySelectorAll('button')];
      const at = items.indexOf(document.activeElement) + (e.key === 'ArrowDown' ? 1 : -1);
      items[(at + items.length) % items.length].focus();
    } else if (!$('menu').hidden && e.key === 'Tab') {
      closeMenu();
    } else if (e.key === 'Escape' && !$('sheet').open) {
      // Escape goes one step back before it closes the popup.
      if (!$('menu').hidden) { e.preventDefault(); closeMenu(); }
      else if (state.view === 'report') { e.preventDefault(); closeReport(); }
      else if (state.view === 'search') { e.preventDefault(); closeSearch(); }
    }
  });

  /* ═════════ Mini report ═════════ */

  const reportRow = () => state.rows[state.reportId] || state.siteRows[state.reportId];

  function openReport(id) {
    if (state.view !== 'report') state.reportFrom = state.view;
    state.reportId = id;
    show('report');
    renderReport();
    $('report').querySelector('[data-focus="back"]').focus();
    const row = reportRow();
    // A name search returns the verdict without the three answers.
    if (!row.installed && row.status === 'ok' && !row.assessments) refreshSiteRow(id);
    // Somebody may have scanned it on the website since we last asked.
    if (row.installed && (row.status === 'not_found' || row.status === 'limit' || (row.status === 'ok' && needsRescan(row)))
      && (scansOnSite() || Date.now() - (row.asked || 0) > RECHECK_TTL)) lookUp([row], loadCount, true);
    askScansLeft();
  }

  function closeReport() {
    const id = state.reportId;
    $('report').replaceChildren();   // the next one starts with its sections closed
    if (state.reportFrom === 'search') {
      show('search');
      renderMatches();
      input.focus();
      return;
    }
    show('home');
    render();
    rowsEl.querySelector(`[data-id="${id}"] .row-main`)?.focus();
  }

  const RING = ['circle', { cx: 33, cy: 33, r: 29, 'stroke-width': 4, 'stroke-dasharray': '52.7 8', transform: 'rotate(-86 33 33)', class: 'ring' }];
  const SHIELD = ['path', { d: 'M33 19l12 4v9c0 8-5 13-12 16-7-3-12-8-12-16v-9z', 'stroke-width': 2.4 }];
  const SHIELD_MARK = {
    allowed: 'm27 33 4.5 4.5L39.5 29',
    review: 'M33 27v8M33 40v.2',
    blocked: 'm28.5 28.5 9 9m0-9-9 9',
    plain: 'M28 33h10',
  };

  /** Tell screen readers when the open report changes, such as a scan that finishes. */
  let announced = {};
  function announceReport(id, text) {
    if (announced.id === id && announced.text !== text) $('reportStatus').textContent = text;
    else if (announced.id !== id) $('reportStatus').textContent = '';
    announced = { id, text };
  }

  /** Words such as "re-checked" are not split at the end of a line. */
  const keepWords = (text) => text.replace(/(\w)-(?=\w)/g, '$1-\u2060');

  function renderReport() {
    const row = reportRow();
    if (!row) return closeReport();
    const root = $('report');
    const focused = root.contains(document.activeElement) ? document.activeElement.dataset.focus : null;
    const opened = [...root.querySelectorAll('details[open]')].map((d) => d.dataset.key);
    const { text, cls } = labelOf(row);
    announceReport(row.id, row.notice ? `${text}. ${row.notice.text}` : text);
    const parts = [];

    const bar = el('div', 'report-bar' + (row.enabled === false ? ' is-off' : ''));
    const back = el('button', 'icon-btn');
    back.type = 'button';
    back.dataset.focus = 'back';
    back.setAttribute('aria-label', 'Back');
    back.title = 'Back';
    back.append(icon('m14.5 6-6 6 6 6', 19));
    back.addEventListener('click', closeReport);
    const name = el('h1', null, row.name);
    name.id = 'reportName';
    name.title = row.name;
    bar.append(back, iconNode(row), name);
    if (row.installed) {
      if (row.removable || (row.optionsUrl && row.enabled)) {
        const more = el('button', 'icon-btn');
        more.type = 'button';
        more.dataset.focus = 'more';
        more.setAttribute('aria-label', 'More');
        more.setAttribute('aria-haspopup', 'menu');
        more.title = 'More';
        more.append(icon('M6 12h.01M12 12h.01M18 12h.01', 19));
        more.firstChild.style.strokeWidth = 2.6;
        more.addEventListener('click', (e) => openMenu(e, row.id));
        bar.append(more);
      }
      if (needsRepair(row)) bar.append(repairNode(row));
      else {
        const sw = switchNode(row);
        sw.dataset.focus = 'switch';
        paintSwitch(sw, row);
        bar.append(sw);
      }
    }
    parts.push(bar);

    const card = el('div', `card card-${cls}` + (IN_PROGRESS.has(row.status) ? ' is-busy' : ''));
    const words = el('div');
    // A result for another version is grey, and the text below says which version it is for.
    const verdict = row.status === 'ok' && text !== OLDER ? verdictOf(row) : null;
    words.append(
      el('h2', null, verdict ? VERDICTS[verdict].label : text),
      el('p', null, keepWords(row.status === 'ok' ? sentenceOf(row) : (row.message || (STATUS[row.status] || STATUS.error)[1]))),
    );
    if (needsRescan(row) && caveatOf(row) && row.scannedVersion && !sentenceOf(row).includes(row.scannedVersion)) {
      const line = el('p', 'card-versions');
      line.append(el('span', null, `Scanned ${row.scannedVersion}.`), ' ', el('span', null, `You have ${row.version}.`));
      words.append(line);
    }
    card.append(svg(58, 66, [RING, SHIELD, ['path', { d: SHIELD_MARK[cls], 'stroke-width': 3 }]]), words);
    parts.push(card);
    if (needsRepair(row)) parts.push(el('p', 'report-note', 'Its files may be missing or damaged. Repair it in Chrome' + (row.fromStore ? ', or get it again from the store.' : '.')));

    if (row.status === 'ok' && row.assessments) {
      const list = el('dl', 'questions');
      for (const [key, question] of QUESTIONS) {
        const [answer, tone] = answerOf(row.assessments[key]);
        const line = el('div');
        line.append(el('dt', null, question), el('dd', caveatOf(row) ? '' : tone, answer));
        list.append(line);
      }
      parts.push(list);
    }

    // The server's reasons, word for word. An old report it could not check again has none to show.
    const found = row.status === 'ok' && ['BLOCK', 'NEEDS_REVIEW'].includes(verdictOf(row)) && row.decision.authority !== 'rescan_required'
      ? row.decision.reasons : [];
    const sections = el('div', 'sections');
    if (found.length) {
      sections.append(sectionNode('found', caveatOf(row) && row.scannedVersion ? `What we found in ${row.scannedVersion}` : 'What we found', found, opened));
    }
    if (row.permissions) sections.append(sectionNode('permissions', 'Permissions listed by Chrome', row.permissions, opened));
    if (sections.childElementCount) parts.push(sections);

    const foot = reportFoot(row);
    if (foot) parts.push(foot);
    root.replaceChildren(...parts);
    if (focused) {
      const next = root.querySelector(`[data-focus="${focused}"]`) || (focused === 'rescan' && root.querySelector('[data-focus="main"]'));
      (next || back).focus();
    }
  }

  /** Long text stays behind one line until it is opened. */
  function sectionNode(key, title, items, opened) {
    if (!items.length) {
      const line = el('div', 'section-line');
      line.append(el('h3', null, title), el('span', 'count', 'None'));
      return line;
    }
    const box = el('details');
    box.dataset.key = key;
    box.open = opened.includes(key);
    const line = el('summary', 'section-line');
    line.dataset.focus = key;
    const chevron = icon('m7 10 5 5 5-5', 18);
    chevron.classList.add('chevron');
    line.append(el('h3', null, title), el('span', 'count', String(items.length)), chevron);
    const list = el('ul');
    list.append(...items.map((text) => el('li', null, text)));
    box.append(line, list);
    return box;
  }

  function reportFoot(row) {
    const foot = el('div', 'report-foot');
    const button = (label, run) => {
      const b = el('button', 'btn', label);
      b.type = 'button';
      b.style.width = '100%';
      b.dataset.focus = 'main';
      b.addEventListener('click', run);
      return b;
    };
    const link = (label, href) => {
      const a = el('a', 'btn', label);
      a.href = href;
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      a.dataset.focus = 'main';
      a.title = 'Opens on extensionshield.com';
      a.append(icon('M8 16 16.5 7.5M9.5 7.5h7v7', 17));
      return a;
    };
    const signIn = () => {
      const a = link('Sign in to scan more', `${API}/auth/sign-in?next=${encodeURIComponent('/scan?url=' + row.id)}`);
      a.addEventListener('click', () => goesToSite(row.id));
      return a;
    };
    // A new scan counts toward the daily limit. Redoing an old or failed one doesn't.
    const counted = row.status === 'not_found' && !row.freeScan;
    if (row.status === 'ok') {
      const report = link('See the full report', reportUrl(row.id));
      if (!needsRescan(row)) {
        foot.append(report, el('p', null, 'Opens on extensionshield.com'));
        return foot;
      }
      if (row.notice) {
        const notice = el('p', 'notice');
        notice.append(icon('M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18ZM12 11v5M12 8v.01', 18), el('span', null, row.notice.text));
        foot.append(notice);
      }
      const actions = el('div', 'foot-actions');
      actions.append(report);
      if (row.notice?.limit) actions.append(signIn());
      else if (state.limits?.rescans && (!row.notice || row.notice.retry)) {
        const rescan = button(row.notice ? 'Try again' : 'Rescan', () => requestScan(row.id));
        rescan.dataset.focus = 'rescan';
        rescan.prepend(icon('M19.5 12a7.5 7.5 0 1 1-2.2-5.3L19.5 9M19.5 4.5V9H15', 17));
        actions.append(rescan);
      }
      if (actions.childElementCount > 1) report.classList.add('btn-quiet');   // one main button at a time
      foot.append(actions);
    } else if (counted && scansLeft() === 0) {
      foot.append(signIn(), el('p', null, 'No new scans left today. Opens on extensionshield.com'));
    } else if (CAN_SCAN.has(row.status)) {
      foot.append(button(row.status === 'not_found' ? 'Scan now' : 'Try again', () => requestScan(row.id)));
      if (counted && scansLeft()) foot.append(el('p', null, `${scansLeft()} new ${scansLeft() === 1 ? 'scan' : 'scans'} left today`));
    } else if (row.status === 'limit') {
      foot.append(signIn(), el('p', null, 'Opens on extensionshield.com'));
    } else if (NO_CONNECTION.has(row.status)) {
      foot.append(button('Try again', () => (wasMissed(row) ? requestScan(row.id) : row.installed ? load() : refreshSiteRow(row.id))));
    } else {
      return null;
    }
    return foot;
  }

  /* ═════════ Scans (only when asked for) ═════════ */

  const rowsWithId = (id) => [state.rows[id], state.siteRows[id]].filter(Boolean);

  const requestScan = (id) => requestScans([id]);
  async function requestScans(ids) {
    ids.flatMap(rowsWithId).forEach((r) => { r.status = 'queued'; r.message = null; r.notice = null; });
    // Shown at once. The worker's own list follows through storage.
    const added = ids.filter((id) => !state.queue.includes(id));
    state.batch = (state.queue.length ? state.batch : []).concat(added);
    state.queue = state.queue.concat(added);
    render();
    const res = await sendToBackground({ action: 'queueScans', extensionIds: ids });
    if (!res || res.error) {
      ids.forEach((id) => applyScanRecord(id, { state: 'error' }));
      state.queue = state.queue.filter((id) => !added.includes(id));
      render();
    }
  }

  function limitText(until) {
    if (!(until > Date.now())) return null;
    return `Sign in on extensionshield.com to scan more, or try again after ${timeOf(until)}.`;
  }

  const RESCAN_FAILED = {
    limit: STATUS.limit.join('. '),
    timeout: 'The rescan is taking longer than expected.',
    offline: STATUS.offline[1],
    unavailable: STATUS.unavailable[1],
    busy: STATUS.busy[1],
  };

  /** A rescan that fails must not hide the result we already had. It stays, with a line that says what happened. */
  function keepOldResult(row) {
    if (!row.decision || !needsRescan({ ...row, status: 'ok' })) return;
    const text = row.message || RESCAN_FAILED[row.status] || 'The rescan didn’t finish.';
    // Trying again doesn't help when the server gave a reason.
    row.notice = { text, retry: !row.message && row.status !== 'limit', limit: row.status === 'limit' };
    row.status = 'ok';
    row.message = null;
  }

  function applyScanRecord(id, rec) {
    if (!rec) return;
    for (const row of rowsWithId(id)) {
      if (rec.state === 'ok' && ScanDecision.hasDecisionProjection(rec.projection)) {
        Object.assign(row, resultFromProjection(rec.projection), { message: null });
        // Asked for a new scan, got the saved one. The server may say why.
        row.notice = needsRescan(row) ? { text: rec.note || 'No newer result yet. Try again later.' } : null;
        if (row.installed) writeCache(row);
        else if (rec.name) row.name = rec.name;
      } else if (rec.state && rec.state !== 'ok') {
        row.status = rec.state;
        row.missed = NO_CONNECTION.has(rec.state);
        row.said = rec.state === 'limit' ? rec.message : null;
        row.message = (rec.state === 'limit' && limitText(rec.until)) || rec.message || null;
        if (!IN_PROGRESS.has(rec.state)) keepOldResult(row);
      }
    }
  }

  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== 'local') return;
    let touched = false;
    if (changes[QUEUE_KEY]) {
      state.queue = changes[QUEUE_KEY].newValue || [];
      if (changes[BATCH_KEY]) state.batch = changes[BATCH_KEY].newValue || [];
      touched = true;
      if (!state.queue.length && unscanned().length) readScansLeft();
    }
    for (const [key, change] of Object.entries(changes)) {
      if (!key.startsWith(SCAN_KEY_PREFIX)) continue;
      applyScanRecord(key.slice(SCAN_KEY_PREFIX.length), change.newValue);
      touched = true;
    }
    if (touched) render();
  });

  /* ═════════ Load ═════════ */

  async function getInstalled() {
    const all = await chrome.management.getAll();
    return all.filter((e) => e.type === 'extension' && e.id !== SELF_ID);
  }

  function mergeLocal(ext) {
    const known = state.rows[ext.id];
    const local = localPart(ext);
    if (local.enabled || state.refused[ext.id] !== local.version) setRefused(ext.id, null);
    if (known && known.version === local.version) Object.assign(known, local);
    else state.rows[ext.id] = Object.assign({ status: isLocalCopy(ext) ? 'local' : 'checking' }, local);
  }

  const readAccess = (exts) => Promise.all(exts.map(async (ext) => {
    const access = await accessOf(ext);
    if (state.rows[ext.id]) Object.assign(state.rows[ext.id], access);
  }));

  let loadCount = 0;
  async function load() {
    const turn = ++loadCount;
    showError();
    let exts;
    try {
      exts = await getInstalled();
    } catch {
      show('home');
      showError('Chrome didn’t share the list of extensions.');
      return;
    }
    if (turn !== loadCount) return;
    state.rows = {};
    exts.forEach(mergeLocal);
    Object.keys(state.refused).forEach((id) => { if (!state.rows[id]) setRefused(id, null); });
    if (state.view !== 'report' && state.view !== 'search') show('home');
    // Usually a few milliseconds, so nothing moves after the list appears.
    const access = readAccess(exts);
    await Promise.race([access, new Promise((done) => { setTimeout(done, 200); })]);
    if (turn !== loadCount) return;
    render();
    access.then(render);
    await lookUp(Object.values(state.rows), turn);
  }

  /** Fill in the verdicts for these rows: saved ones first, then the server's. */
  async function lookUp(rows, turn = loadCount, again = false) {
    const known = rows.filter((r) => r.status !== 'local');
    const cached = await readCache(known);
    for (const row of known) {
      if (!cached[row.id]) continue;
      const { result, fresh } = cached[row.id];
      // An older saved Allowed waits for the server. Needs review and Blocked show at once.
      const waits = !fresh && verdictOf(result) === 'ALLOW';
      Object.assign(row, result, waits ? { status: 'checking' } : null);
    }
    let records = await readScanRecords(known.map((r) => r.id));
    // A new scan of an older result may still be running.
    const showRescan = (row) => {
      const rec = records[row.id];
      if (needsRescan(row) && rec && IN_PROGRESS.has(rec.state) && isCurrent(row.id, rec)) applyScanRecord(row.id, rec);
    };
    known.forEach(showRescan);
    for (const row of known) {
      const rec = records[row.id];
      const { none } = cached[row.id] || {};
      // Not scanned when we last asked. The worker may have done it since.
      if (none && rec && (isCurrent(row.id, rec) || (rec.t > none && !IN_PROGRESS.has(rec.state) && rec.state !== 'limit'))) applyScanRecord(row.id, rec);
      if (none && row.status === 'ok') cached[row.id].fresh = true;
    }
    render();
    const early = unscanned().length > 0 && !state.queue.length;
    if (early && !again) readScansLeft();
    const wanted = known.filter((r) => again || !cached[r.id]?.fresh || (scansOnSite() && maybeScannedOnSite(r)));
    if (!wanted.length) return;
    const ids = wanted.map((r) => r.id);

    const batch = await fetchBatchResults(ids);
    records = await readScanRecords(ids);
    if (turn !== loadCount) return;
    if (batch._st) {
      if (again) return;
      for (const row of wanted) {
        if (row.status === 'checking') row.status = verdictOf(row) === 'ALLOW' ? 'unconfirmed' : batch._st;
      }
      showError(...TROUBLE[batch._st]);
      render();
      return;
    }

    for (const row of wanted) {
      const payload = batch[row.id];
      if (!payload) row.status = 'error';
      else if (payload._st) {
        row.status = payload._st === 'not_found' ? 'not_found' : 'unavailable';
        if (row.status === 'not_found') writeCache(row);
      } else {
        Object.assign(row, resultFromPayload(payload));
        if (row.status === 'ok') writeCache(row);
      }
      const rec = records[row.id];
      if (row.status !== 'ok' && rec && isCurrent(row.id, rec)) applyScanRecord(row.id, rec);
      showRescan(row);
    }
    render();
    sendToBackground({ action: 'refreshBadge' });
    if (!early && unscanned().length && !state.queue.length) readScansLeft();
  }

  /** A stored scan record still describes what is happening. */
  function isCurrent(id, rec) {
    if (rec.state === 'limit') return Date.now() < rec.until;
    return IN_PROGRESS.has(rec.state) && (state.queue.includes(id) || Date.now() - rec.t < PROGRESS_TTL);
  }

  /* ═════════ First run ═════════ */

  $('grantBtn').addEventListener('click', async () => {
    $('onboardingError').hidden = true;
    const granted = await chrome.permissions.request({ permissions: ['management'] }).catch(() => false);
    if (!granted) {
      $('onboardingError').textContent = 'Chrome didn’t allow it. You can try again.';
      $('onboardingError').hidden = false;
      $('skipToSearchBtn').hidden = false;
      return;
    }
    state.hasPermission = true;
    watchInstalled();
    load();
  });
  $('skipToSearchBtn').addEventListener('click', () => openSearch());
  $('emptyToSearchBtn').addEventListener('click', () => openSearch());

  /* ═════════ Search ═════════ */

  function extractExtensionId(value) {
    const m = value.match(/(?:^|[^a-z])([a-p]{32})(?![a-z])/i);
    return m ? m[1].toLowerCase() : null;
  }

  /** The name in a store link ("/detail/cookie-cleaner/<id>"), until the site gives the real one. */
  function nameFromLink(value) {
    const m = value.match(/\/detail\/([^/?#]{2,})\/[a-p]{32}/i);
    if (!m) return 'This extension';
    let words = m[1];
    try { words = decodeURIComponent(words); } catch { /* keep it as typed */ }
    words = words.replace(/-+/g, ' ').trim();
    return words.charAt(0).toUpperCase() + words.slice(1);
  }

  /** `quiet` text is only for screen readers, when the screen already shows what to do. */
  function setMessage(text, quiet) {
    $('scanUrlMessage').textContent = text || '';
    $('scanUrlMessage').classList.toggle('is-quiet', !!quiet);
  }

  function openSearch() {
    show('search');
    renderMatches();
    input.focus();
    input.select();
  }
  function closeSearch() {
    if (!state.hasPermission) return show('onboarding');
    show('home');
    render();
    $('searchBtn').focus();
  }
  $('searchBtn').addEventListener('click', openSearch);
  $('searchBack').addEventListener('click', closeSearch);

  /** Your own extensions match while you type. Nothing is sent until you ask for it. */
  function renderMatches() {
    const query = input.value.trim();
    const id = extractExtensionId(query);
    const own = query ? sortedRows().filter((r) => (id ? r.id === id : r.name.toLowerCase().includes(query.toLowerCase()))) : [];
    const box = $('ownMatches');
    const same = own.length === box.children.length && own.every((r, i) => box.children[i].firstChild.dataset.id === r.id
      && box.children[i].dataset.repair === String(needsRepair(r)));
    if (same) own.forEach((r, i) => paintRow(box.children[i], r));
    else box.replaceChildren(...own.map(buildRow));
    box.hidden = !own.length;
    $('lookupBtn').hidden = !query || (id && own.length > 0);
    $('lookupText').textContent = id ? 'Check this extension' : `Look up “${query}” on extensionshield.com`;
    $('searchHint').hidden = !!query;
    for (const li of $('scanResultRows').children) {
      const row = state.siteRows[li.firstChild.dataset.id];
      if (row) paintRow(li, row);
    }
  }

  let searchTurn = 0;
  function clearSiteResults() {
    searchTurn++;
    setMessage('');
    $('scanResultRows').replaceChildren();
    $('scanResultRows').hidden = true;
    $('storeLink').hidden = true;
  }
  input.addEventListener('input', () => { clearSiteResults(); renderMatches(); });

  function siteRow(id, name) {
    return { id, name: name || id, version: '', iconUrl: siteIcon(id), status: 'checking' };
  }

  async function refreshSiteRow(id) {
    const row = state.siteRows[id];
    if (row.status !== 'ok') { row.status = 'checking'; renderReport(); }
    const payload = await fetchResults(id);
    if (payload._st) {
      if (row.status !== 'ok') row.status = payload._st;
      row.freeScan = payload.rescan_needed === true;
    } else {
      Object.assign(row, resultFromPayload(payload));
      row.name = extractName(payload) || row.name;
    }
    const rec = (await readScanRecords([id]))[id];
    if (row.status !== 'ok' && rec && isCurrent(id, rec)) applyScanRecord(id, rec);
    render();
    askScansLeft();
  }

  function checkById(id, link) {
    if (state.rows[id]) return openReport(id);
    state.siteRows[id] = siteRow(id, nameFromLink(link));
    openReport(id);
    refreshSiteRow(id);
  }

  async function checkByName(query) {
    clearSiteResults();
    const turn = searchTurn;
    setMessage('Searching…');
    const found = await searchScans(query);
    if (turn !== searchTurn) return;
    if (found._st) return setMessage(STATUS[found._st][1]);
    const rows = found.filter((s) => s.extension_id || s.id).map((s) => {
      const id = s.extension_id || s.id;
      return Object.assign(siteRow(id, extractName(s)), resultFromPayload(s));
    });
    if (!rows.length) {
      setMessage('No match on extensionshield.com.', true);
      $('storeLink').href = 'https://chromewebstore.google.com/search/' + encodeURIComponent(query);
      $('storeLink').hidden = false;
      $('lookupBtn').hidden = true;
      return;
    }
    rows.forEach((r) => { state.siteRows[r.id] = r; });
    setMessage('On extensionshield.com');
    $('scanResultRows').replaceChildren(...rows.map(buildRow));
    $('scanResultRows').hidden = false;
  }

  function lookUpInput() {
    const query = input.value.trim();
    if (!query) return;
    const id = extractExtensionId(query);
    if (id) return checkById(id, query);
    if (/^https?:\/\//i.test(query)) return setMessage('That isn’t a Chrome Web Store extension link.');
    checkByName(query);
  }
  $('scanForm').addEventListener('submit', (e) => { e.preventDefault(); lookUpInput(); });
  $('lookupBtn').addEventListener('click', lookUpInput);

  /* ═════════ Changes made outside the popup ═════════ */

  let watching = false;
  function watchInstalled() {
    if (watching || !chrome.management) return;
    watching = true;
    const sync = (ext) => {
      if (ext.type !== 'extension' || ext.id === SELF_ID || state.switching || inFlight.has(ext.id)) return;
      const isNew = !state.rows[ext.id] || state.rows[ext.id].version !== ext.version;
      mergeLocal(ext);
      render();
      if (isNew) {
        readAccess([ext]).then(render);
        lookUp([state.rows[ext.id]]);
      }
    };
    chrome.management.onEnabled.addListener(sync);
    chrome.management.onDisabled.addListener(sync);
    chrome.management.onInstalled.addListener(sync);
    chrome.management.onUninstalled.addListener(forget);
  }

  /* ═════════ Start ═════════ */

  // Read at once, not from chrome.storage, so the popup opens at its final size.
  setLayout(localStorage.getItem(LAYOUT_KEY) === 'grid' ? 'grid' : 'list');

  (async () => {
    const [saved, allowed] = await Promise.all([
      chrome.storage.local.get([MODE_KEY, KEEP_KEY, REFUSED_KEY, QUEUE_KEY, BATCH_KEY, SITE_SCAN_KEY]),
      chrome.permissions.contains({ permissions: ['management'] }),
    ]);
    if (saved[MODE_KEY] && saved[MODE_KEY].name) state.mode = saved[MODE_KEY];
    if (state.mode.name === 'privacy') state.tab = 'privacy';
    state.keep = new Set(saved[KEEP_KEY] || []);
    state.refused = saved[REFUSED_KEY] || {};
    state.queue = saved[QUEUE_KEY] || [];
    state.batch = saved[BATCH_KEY] || [];
    state.siteScan = saved[SITE_SCAN_KEY];
    // Chrome may have stopped the worker. Any message starts it, and it goes on where it was.
    if (state.queue.length) sendToBackground({ action: 'refreshBadge' });
    state.hasPermission = allowed;
    if (!allowed) return show('onboarding');
    watchInstalled();
    watchSite();
    await load();
  })();
})();
