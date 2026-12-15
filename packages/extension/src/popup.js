/* ExtensionShield – popup
 *
 * Data flow
 *   1. chrome.management.getAll()          → list of installed extensions
 *   2. POST /api/scan/batch-results        → one request for every ID (≤50 per call)
 *   3. Unscanned IDs are handed to the service worker (background.js), which
 *      triggers scans one at a time under the API's 6/min limit and writes
 *      progress to chrome.storage.local ("es_scan_<id>").
 *   4. The popup listens to chrome.storage.onChanged and updates rows live —
 *      the user can close the popup and results will be there on reopen.
 */
(function () {
  'use strict';

  /* ── Config ── */
  var API = 'https://extensionshield.com';
  var BATCH_LIMIT = 50;
  var CACHE_TTL = 6 * 3600 * 1000;
  var THEME_KEY = 'es:theme';
  var SCAN_KEY_PREFIX = 'es_scan_' + ScanDecision.storageRevision + '_';
  var SELF_ID = chrome.runtime.id;

  /* ── DOM ── */
  var $ = function (id) { return document.getElementById(id); };
  var app = $('app');
  var rowsEl = $('rows');
  var summaryEl = $('summary');
  var statusText = $('statusText');
  var errorBar = $('errorBar');
  var errorText = $('errorText');
  var errorRetry = $('errorRetry');
  var emptyState = $('emptyState');
  var filterEmpty = $('filterEmpty');
  var onboarding = $('onboarding');
  var onboardingError = $('onboardingError');
  var grantBtn = $('grantBtn');
  var skipToUrlBtn = $('skipToUrlBtn');
  var emptyToUrlBtn = $('emptyToUrlBtn');
  var rescanBtn = $('rescanBtn');
  var themeToggle = $('themeToggle');
  var footerMeta = $('footerMeta');
  var toastEl = $('toast');
  var tabExtensions = $('tabExtensions');
  var tabScanUrl = $('tabScanUrl');
  var paneExtensions = $('paneExtensions');
  var paneScanUrl = $('paneScanUrl');
  var scanForm = $('scanForm');
  var scanUrlInput = $('scanUrlInput');
  var scanUrlSubmit = $('scanUrlSubmit');
  var scanUrlMessage = $('scanUrlMessage');
  var scanSearchContainer = $('scanSearchContainer');
  var scanResultRows = $('scanResultRows');
  var scanHint = $('scanHint');

  /* ── State ── */
  var state = {
    exts: [],          // chrome.management.ExtensionInfo[]
    rows: {},          // id → row model
    filter: 'all',
    hasPermission: false,
    lastCheckedAt: null
  };

  /* ═══════════════════════════════════════════════════════════════════════
     Theme
     ═══════════════════════════════════════════════════════════════════════ */
  function applyTheme(theme) {
    var isDark = theme === 'dark';
    document.documentElement.classList.toggle('dark', isDark);
    if (themeToggle) themeToggle.setAttribute('aria-label', isDark ? 'Switch to light mode' : 'Switch to dark mode');
  }
  function initTheme() {
    chrome.storage.local.get([THEME_KEY], function (r) {
      var stored = r && r[THEME_KEY];
      if (stored === 'dark' || stored === 'light') return applyTheme(stored);
      var prefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
      applyTheme(prefersDark ? 'dark' : 'light');
    });
  }
  if (themeToggle) {
    themeToggle.addEventListener('click', function () {
      var next = document.documentElement.classList.contains('dark') ? 'light' : 'dark';
      var o = {}; o[THEME_KEY] = next;
      chrome.storage.local.set(o);
      applyTheme(next);
    });
  }

  /* ═══════════════════════════════════════════════════════════════════════
     Tabs
     ═══════════════════════════════════════════════════════════════════════ */
  var tabs = [tabExtensions, tabScanUrl];
  var panes = [paneExtensions, paneScanUrl];

  function switchTab(name, focus) {
    for (var i = 0; i < tabs.length; i++) {
      var on = tabs[i].getAttribute('data-tab') === name;
      tabs[i].setAttribute('aria-selected', on ? 'true' : 'false');
      tabs[i].tabIndex = on ? 0 : -1;
      panes[i].classList.toggle('is-active', on);
      panes[i].hidden = !on;
      if (on && focus) tabs[i].focus();
    }
    if (name === 'scanurl' && scanUrlInput && !focus) scanUrlInput.focus();
  }
  tabs.forEach(function (tab, i) {
    tab.addEventListener('click', function () { switchTab(tab.getAttribute('data-tab')); });
    tab.addEventListener('keydown', function (e) {
      if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
      e.preventDefault();
      var next = (i + (e.key === 'ArrowRight' ? 1 : tabs.length - 1)) % tabs.length;
      switchTab(tabs[next].getAttribute('data-tab'), true);
    });
  });
  if (skipToUrlBtn) skipToUrlBtn.addEventListener('click', function () { switchTab('scanurl'); });
  if (emptyToUrlBtn) emptyToUrlBtn.addEventListener('click', function () { switchTab('scanurl'); });

  /* ═══════════════════════════════════════════════════════════════════════
     Helpers
     ═══════════════════════════════════════════════════════════════════════ */
  function esc(s) {
    var d = document.createElement('div');
    d.textContent = s == null ? '' : String(s);
    return d.innerHTML;
  }

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }

  var toastTimer = null;
  function toast(msg) {
    if (!toastEl) return;
    toastEl.textContent = msg;
    toastEl.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { toastEl.hidden = true; }, 2600);
  }

  function relTime(ts) {
    if (!ts) return '';
    var s = Math.max(0, Math.round((Date.now() - ts) / 1000));
    if (s < 45) return 'just now';
    if (s < 3600) return Math.round(s / 60) + ' min ago';
    if (s < 86400) return Math.round(s / 3600) + ' h ago';
    return Math.round(s / 86400) + ' d ago';
  }

  function getIconUrl(ext) {
    var icons = ext && ext.icons;
    if (!icons || !icons.length) return null;
    var best = null;
    for (var i = 0; i < icons.length; i++) {
      var ic = icons[i];
      if (!ic || !ic.url) continue;
      if (!best || Math.abs((ic.size || 0) - 32) < Math.abs((best.size || 0) - 32)) best = ic;
    }
    return best ? best.url : null;
  }

  /* ═══════════════════════════════════════════════════════════════════════
     Verdict and assessments (ScanDecision in scan-decision.js; covered by
     tests/extension). The pill is the served verdict and the three marks are
     the served assessments. Nothing here reads a score.
     ═══════════════════════════════════════════════════════════════════════ */
  var VERDICT_VIEW = {
    BLOCK: { bucket: 'high', label: 'Blocked', cls: 'r-high' },
    NEEDS_REVIEW: { bucket: 'med', label: 'Review', cls: 'r-med' },
    ALLOW: { bucket: 'safe', label: 'Allowed', cls: 'r-safe' }
  };
  var COVERAGE_LABEL = { full: 'Code analysis ran', partial: 'Partial coverage', limited: 'Limited coverage' };

  function verdictOf(row) {
    return row && row.decision && VERDICT_VIEW[row.decision.verdict] ? row.decision.verdict : null;
  }

  function caveatOf(row) {
    return ScanDecision.versionCaveat(row.scannedVersion, row.version);
  }

  /** Filter and sort bucket. A scan of another version is never shown as a verdict colour. */
  function riskBucket(row) {
    if (row.status !== 'ok') return 'unk';
    var v = verdictOf(row);
    if (!v || caveatOf(row)) return 'unk';
    return VERDICT_VIEW[v].bucket;
  }

  function assessmentSignal(a) {
    if (!a) return { level: 'unknown', label: 'Unavailable' };
    if (a.level === 'none') {
      if (a.coverage === 'complete') return { level: 'ok', label: 'Nothing found' };
      return { level: 'unknown', label: a.coverage === 'partial' ? 'Partly analyzed' : 'Not analyzed' };
    }
    if (a.level === 'note') return { level: 'ok', label: 'Note' };
    if (a.level === 'concern') return { level: 'warn', label: 'Concern' };
    return { level: 'high', label: 'Violation' };
  }

  function extractName(p) {
    return (p && (p.extension_name ||
      (p.metadata && (p.metadata.title || p.metadata.name)) ||
      (p.manifest && p.manifest.name))) || null;
  }

  function slugify(name) {
    return String(name).toLowerCase()
      .replace(/[:\-–—_/\\|]+/g, '-')
      .replace(/[^a-z0-9\s-]/g, '')
      .replace(/\s+/g, '-')
      .replace(/-+/g, '-')
      .replace(/^-+|-+$/g, '');
  }

  function extractReportUrl(p, extId) {
    var slug = p && (p.slug || p.extension_slug);
    if (!slug || typeof slug !== 'string' || !slug.trim()) {
      var extName = extractName(p);
      if (extName) slug = slugify(extName);
    }
    var id = (slug && typeof slug === 'string' && slug.trim()) ? slug : extId;
    return API + '/scan/results/' + encodeURIComponent(id);
  }

  function progressUrl(extId) {
    return API + '/scan/progress/' + encodeURIComponent(extId);
  }

  /** Build a row model from an API payload. `base` carries local metadata. */
  function rowFromPayload(p, base) {
    return rowFromProjection(ScanDecision.read(p), base, extractName(p), extractReportUrl(p, base.id));
  }

  /** Build a row from a decision projection (ScanDecision.read), as the service worker stores it. */
  function rowFromProjection(projection, base, name, url) {
    var a = projection.assessments || {};
    return {
      id: base.id,
      name: base.name || name || base.id,
      version: base.version || '',
      enabled: base.enabled !== false,
      iconUrl: base.iconUrl || null,
      decision: projection.decision,
      coverage: projection.coverage,
      scannedVersion: projection.scannedVersion,
      assessments: projection.assessments,
      signals: {
        security: assessmentSignal(a.security),
        privacy: assessmentSignal(a.privacy),
        governance: assessmentSignal(a.governance)
      },
      findings: projection.findings,
      url: url || API + '/scan/results/' + encodeURIComponent(base.id),
      status: 'ok',
      checkedAt: Date.now()
    };
  }

  /* ═══════════════════════════════════════════════════════════════════════
     Storage: result cache + background scan records
     ═══════════════════════════════════════════════════════════════════════ */
  function cacheKey(id, ver) { return 'es:' + ScanDecision.storageRevision + ':' + id + ':' + (ver || ''); }

  function readCache(exts) {
    return new Promise(function (resolve) {
      var keys = exts.map(function (e) { return cacheKey(e.id, e.version); });
      chrome.storage.local.get(keys, function (r) {
        var out = {};
        if (chrome.runtime.lastError || !r) return resolve(out);
        exts.forEach(function (e) {
          var hit = r[cacheKey(e.id, e.version)];
          if (hit && hit.t && Date.now() - hit.t < CACHE_TTL && ScanDecision.hasDecisionProjection(hit.d)) out[e.id] = hit.d;
        });
        resolve(out);
      });
    });
  }

  function writeCache(row) {
    var o = {}; o[cacheKey(row.id, row.version)] = { t: Date.now(), d: row };
    chrome.storage.local.set(o);
  }

  function clearCache(exts) {
    return new Promise(function (resolve) {
      var keys = exts.map(function (e) { return cacheKey(e.id, e.version); });
      chrome.storage.local.remove(keys, function () { resolve(); });
    });
  }

  function readScanRecords(ids) {
    return new Promise(function (resolve) {
      chrome.storage.local.get(ids.map(function (id) { return SCAN_KEY_PREFIX + id; }), function (r) {
        var out = {};
        if (chrome.runtime.lastError || !r) return resolve(out);
        ids.forEach(function (id) { if (r[SCAN_KEY_PREFIX + id]) out[id] = r[SCAN_KEY_PREFIX + id]; });
        resolve(out);
      });
    });
  }

  /* ═══════════════════════════════════════════════════════════════════════
     API
     ═══════════════════════════════════════════════════════════════════════ */
  function fetchBatchResults(ids) {
    var chunks = [];
    for (var i = 0; i < ids.length; i += BATCH_LIMIT) chunks.push(ids.slice(i, i + BATCH_LIMIT));
    return Promise.all(chunks.map(function (chunk) {
      return fetch(API + '/api/scan/batch-results', {
        method: 'POST',
        cache: 'no-store',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ extension_ids: chunk })
      }).then(function (res) {
        if (res.status === 503) return { _st: 'unavailable' };
        if (!res.ok) return { _st: 'error' };
        return res.json();
      });
    })).then(function (parts) {
      var merged = {};
      for (var j = 0; j < parts.length; j++) {
        if (parts[j] && parts[j]._st) return parts[j];
        Object.keys(parts[j] || {}).forEach(function (k) { merged[k] = parts[j][k]; });
      }
      return merged;
    });
  }

  function fetchResults(extId) {
    return fetch(API + '/api/scan/results/' + encodeURIComponent(extId), {
      headers: { 'X-Prefer-Soft-NotFound': 'true' }
    }).then(function (res) {
      if (res.status === 404) return { _st: 'not_found' };
      if (res.status === 503) return { _st: 'unavailable' };
      if (!res.ok) return { _st: 'error' };
      return res.json().then(function (j) {
        if (j && j._st === 'not_found') return { _st: 'not_found' };
        j._st = 'ok';
        return j;
      });
    }).catch(function () { return { _st: 'offline' }; });
  }

  function searchScans(query) {
    return fetch(API + '/api/recent?limit=6&search=' + encodeURIComponent(query))
      .then(function (res) { return res.ok ? res.json() : { recent: [] }; })
      .then(function (body) {
        if (Array.isArray(body)) return body;
        return (body && Array.isArray(body.recent)) ? body.recent : [];
      })
      .catch(function () { return null; });
  }

  function sendToBackground(msg) {
    return new Promise(function (resolve) {
      try {
        chrome.runtime.sendMessage(msg, function (res) {
          if (chrome.runtime.lastError) return resolve(null);
          resolve(res);
        });
      } catch (e) { resolve(null); }
    });
  }

  /* ═══════════════════════════════════════════════════════════════════════
     Rendering
     ═══════════════════════════════════════════════════════════════════════ */
  var SORT_RANK = { high: 0, med: 1, unk: 2, safe: 3 };

  function sortedRows() {
    var list = Object.keys(state.rows).map(function (id) { return state.rows[id]; });
    list.sort(function (a, b) {
      var ra = SORT_RANK[riskBucket(a)], rb = SORT_RANK[riskBucket(b)];
      if (ra !== rb) return ra - rb;
      if (a.enabled !== b.enabled) return a.enabled ? -1 : 1;
      return String(a.name).localeCompare(String(b.name));
    });
    return list;
  }

  function pillFor(row) {
    var pill;
    if (row.status === 'ok') {
      var v = verdictOf(row);
      var caveat = caveatOf(row);
      pill = el('span', 'risk-pill ' + (v && !caveat ? VERDICT_VIEW[v].cls : 'r-unk'));
      pill.appendChild(el('span', 'risk-label', v ? VERDICT_VIEW[v].label : 'No verdict'));
      pill.title = [
        v ? null : 'No public verdict for this extension',
        caveat,
        row.coverage && COVERAGE_LABEL[row.coverage.level],
        row.coverage && row.coverage.incomplete ? 'Stored decision evidence is incomplete' : null
      ].filter(Boolean).join(' · ');
      return pill;
    }
    if (row.status === 'unconfirmed') {
      // A saved Allowed that could not be re-checked is never shown as Allowed.
      pill = el('span', 'risk-pill r-unk', 'Allowed · Unconfirmed');
      pill.title = 'Could not confirm the saved decision with ExtensionShield';
      return pill;
    }
    if (row.status === 'checking' || row.status === 'scanning') {
      pill = el('span', 'risk-pill r-scanning');
      pill.appendChild(el('span', 'pill-spinner'));
      pill.appendChild(el('span', null, row.status === 'checking' ? 'Checking' : 'Scanning'));
      pill.title = row.status === 'scanning' ? 'Scan running on extensionshield.com — usually under a minute' : '';
      return pill;
    }
    if (row.status === 'queued') {
      pill = el('span', 'risk-pill r-unk', 'Queued');
      pill.title = STATUS_HINTS.queued;
      return pill;
    }
    if (row.status === 'offline' || row.status === 'unavailable') {
      // Service-level problem: the banner owns the single Retry action.
      pill = el('span', 'risk-pill r-unk', 'Unavailable');
      pill.title = STATUS_HINTS[row.status];
      return pill;
    }
    // Recoverable per-extension states render as a button so the user can act.
    var label = row.status === 'not_found' ? 'Scan' : 'Retry';
    pill = el('button', 'risk-pill r-action', label);
    pill.type = 'button';
    pill.title = STATUS_HINTS[row.status] || STATUS_HINTS.error;
    pill.setAttribute('aria-label', label + ' scan for ' + (row.name || row.id) + ' — ' + pill.title);
    pill.addEventListener('click', function (e) {
      e.preventDefault(); e.stopPropagation();
      requestScan([row.id]);
    });
    return pill;
  }

  var STATUS_HINTS = {
    queued: 'Waiting for a scan slot (6 scans per minute)',
    rate_limited: 'Scan limit reached — retry in a minute',
    timeout: 'The scan took longer than expected',
    unavailable: 'extensionshield.com is temporarily unavailable',
    offline: 'Could not reach extensionshield.com',
    error: 'Something went wrong while scanning',
    not_found: 'Not scanned yet',
    unconfirmed: 'Could not confirm the saved decision with ExtensionShield'
  };

  function signalsFor(row) {
    var wrap = el('span', 'signals');
    var s = row.signals || {};
    var parts = [['Security', s.security], ['Privacy', s.privacy], ['Governance', s.governance]];
    var titles = [];
    parts.forEach(function (p) {
      var sig = p[1] || { level: 'unknown', label: '—' };
      var bar = el('span', 'signal sig-' + sig.level);
      wrap.appendChild(bar);
      titles.push(p[0] + ': ' + sig.label);
    });
    wrap.title = titles.join(' · ');
    wrap.setAttribute('aria-label', titles.join(', '));
    return wrap;
  }

  function buildRow(row, opts) {
    opts = opts || {};
    var clickable = row.status === 'ok' || row.status === 'scanning';
    var href = row.status === 'ok' ? row.url : progressUrl(row.id);
    var node = el(clickable ? 'a' : 'div', 'ext-row');
    node.setAttribute('data-id', row.id);
    if (clickable) {
      node.href = href;
      node.target = '_blank';
      node.rel = 'noopener noreferrer';
      node.title = row.status === 'ok' ? 'Open full report for ' + row.name : 'Open scan progress';
    }
    if (row.enabled === false) node.classList.add('is-off');

    if (row.iconUrl) {
      var img = el('img', 'ext-icon');
      img.src = row.iconUrl; img.alt = ''; img.width = 24; img.height = 24;
      img.addEventListener('error', function () {
        var ph = el('span', 'ext-icon-placeholder', String(row.name || row.id || '?').charAt(0));
        ph.setAttribute('aria-hidden', 'true');
        img.replaceWith(ph);
      });
      node.appendChild(img);
    } else {
      var ph = el('span', 'ext-icon-placeholder', String(row.name || row.id || '?').charAt(0));
      ph.setAttribute('aria-hidden', 'true');
      node.appendChild(ph);
    }

    var main = el('div', 'ext-main');
    var nameRow = el('div', 'ext-name-row');
    var displayName = row.name || row.id;
    var name = el('span', 'ext-name', displayName);
    name.title = displayName;
    nameRow.appendChild(name);
    if (row.enabled === false) nameRow.appendChild(el('span', 'ext-tag', 'off'));
    main.appendChild(nameRow);

    var sub = el('div', 'ext-sub');
    if (row.status === 'ok') {
      sub.appendChild(signalsFor(row));
      if (row.findings != null) {
        sub.appendChild(el('span', 'findings', row.findings + ' finding' + (row.findings === 1 ? '' : 's')));
      }
    } else if (STATUS_HINTS[row.status] && row.status !== 'queued') {
      sub.appendChild(el('span', 'ext-hint', STATUS_HINTS[row.status]));
    } else if (row.version && !opts.hideVersion) {
      sub.appendChild(el('span', null, 'v' + row.version));
    }
    if (sub.childNodes.length) main.appendChild(sub);
    node.appendChild(main);

    node.appendChild(pillFor(row));

    if (clickable) {
      var chev = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
      chev.setAttribute('viewBox', '0 0 24 24');
      chev.setAttribute('width', '14'); chev.setAttribute('height', '14');
      chev.setAttribute('fill', 'none'); chev.setAttribute('stroke', 'currentColor');
      chev.setAttribute('stroke-width', '2'); chev.setAttribute('stroke-linecap', 'round'); chev.setAttribute('stroke-linejoin', 'round');
      chev.setAttribute('aria-hidden', 'true');
      chev.classList.add('row-chevron');
      chev.innerHTML = '<path d="M9 18l6-6-6-6"/>';
      node.appendChild(chev);
    }

    var li = el('li');
    li.appendChild(node);
    return li;
  }

  function render() {
    var list = sortedRows();
    var counts = { all: list.length, high: 0, med: 0, safe: 0, unk: 0 };
    list.forEach(function (r) { counts[riskBucket(r)]++; });

    $('cntAll').textContent = counts.all;
    $('cntHigh').textContent = counts.high;
    $('cntMed').textContent = counts.med;
    $('cntSafe').textContent = counts.safe;
    $('cntUnk').textContent = counts.unk;
    var chipNames = { all: 'all extensions', high: 'blocked', med: 'need review', safe: 'allowed', unk: 'pending or without a verdict' };
    document.querySelectorAll('.count[data-filter]').forEach(function (b) {
      var f = b.getAttribute('data-filter');
      b.setAttribute('aria-label', 'Show ' + counts[f] + ' ' + chipNames[f]);
      b.setAttribute('aria-pressed', state.filter === f ? 'true' : 'false');
    });

    var visible = 0;
    rowsEl.innerHTML = '';
    var frag = document.createDocumentFragment();
    list.forEach(function (r) {
      var li = buildRow(r);
      if (state.filter !== 'all' && riskBucket(r) !== state.filter) li.classList.add('is-hidden');
      else visible++;
      frag.appendChild(li);
    });
    rowsEl.appendChild(frag);

    emptyState.hidden = list.length !== 0;
    filterEmpty.hidden = !(list.length !== 0 && visible === 0);
    summaryEl.hidden = list.length === 0;
    if (rescanBtn) rescanBtn.hidden = !state.hasPermission;

    var pending = list.filter(function (r) { return r.status === 'scanning' || r.status === 'queued' || r.status === 'checking'; }).length;
    if (pending > 0) {
      var scanning = list.filter(function (r) { return r.status === 'scanning'; }).length;
      statusText.innerHTML = '<span class="spinner" aria-hidden="true"></span>' +
        (scanning ? 'Scanning ' + scanning + ' of ' + pending + ' — you can close this window' : 'Checking ' + pending + '…');
    } else if (state.lastCheckedAt) {
      statusText.textContent = 'Checked ' + relTime(state.lastCheckedAt);
    } else {
      statusText.textContent = '';
    }
  }

  document.querySelectorAll('.count[data-filter]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      state.filter = btn.getAttribute('data-filter');
      document.querySelectorAll('.count[data-filter]').forEach(function (b) {
        b.classList.toggle('is-active', b === btn);
        b.setAttribute('aria-pressed', b === btn ? 'true' : 'false');
      });
      render();
    });
  });

  function showError(msg, retry) {
    errorText.textContent = msg;
    errorRetry.hidden = !retry;
    errorBar.hidden = false;
  }
  function hideError() { errorBar.hidden = true; }
  errorRetry.addEventListener('click', function () { loadExtensions(false); });

  function setView(v) { app.setAttribute('data-view', v); }

  /* ═══════════════════════════════════════════════════════════════════════
     Scan orchestration
     ═══════════════════════════════════════════════════════════════════════ */
  function applyScanRecord(id, rec) {
    var row = state.rows[id];
    if (!row || !rec) return;
    if (rec.state === 'ok' && rec.projection && ScanDecision.hasDecisionProjection(rec.projection)) {
      state.rows[id] = rowFromProjection(rec.projection, row, rec.name, rec.url);
      writeCache(state.rows[id]);
    } else if (rec.state && rec.state !== 'ok') {
      // queued | scanning | rate_limited | error | timeout | unavailable | not_found
      row.status = rec.state;
    }
  }

  function requestScan(ids) {
    ids.forEach(function (id) { if (state.rows[id]) state.rows[id].status = 'queued'; });
    render();
    sendToBackground({ action: 'queueScans', extensionIds: ids }).then(function (res) {
      if (!res || res.error) {
        ids.forEach(function (id) { if (state.rows[id]) state.rows[id].status = 'error'; });
        render();
        toast('Could not start the scan');
      }
    });
  }

  if (chrome.storage.onChanged) chrome.storage.onChanged.addListener(function (changes, area) {
    if (area !== 'local') return;
    var touched = false;
    Object.keys(changes).forEach(function (k) {
      if (k.indexOf(SCAN_KEY_PREFIX) !== 0) return;
      var id = k.slice(SCAN_KEY_PREFIX.length);
      if (!state.rows[id]) return;
      applyScanRecord(id, changes[k].newValue);
      touched = true;
    });
    if (touched) render();
  });

  function getInstalled() {
    return new Promise(function (resolve, reject) {
      chrome.management.getAll(function (all) {
        if (chrome.runtime.lastError) return reject(new Error(chrome.runtime.lastError.message || 'management unavailable'));
        var out = [];
        (all || []).forEach(function (e) {
          if (e && e.type === 'extension' && e.id !== SELF_ID) out.push(e);
        });
        resolve(out);
      });
    });
  }

  function loadExtensions(force) {
    hideError();
    setView('list');
    if (rescanBtn) rescanBtn.classList.add('is-busy');

    return getInstalled().then(function (exts) {
      state.exts = exts;
      state.rows = {};
      exts.forEach(function (e) {
        state.rows[e.id] = {
          id: e.id, name: e.name || e.id, version: e.version || '', enabled: !!e.enabled,
          iconUrl: getIconUrl(e), decision: null, signals: null, findings: null,
          url: progressUrl(e.id), status: 'checking'
        };
      });
      render();
      if (!exts.length) { if (rescanBtn) rescanBtn.classList.remove('is-busy'); return; }

      var ids = exts.map(function (e) { return e.id; });
      var pre = force ? clearCache(exts).then(function () { return {}; }) : readCache(exts);

      return pre.then(function (cached) {
        Object.keys(cached).forEach(function (id) {
          if (!state.rows[id]) return;
          // A cached Allowed waits for the fresh batch; Review and Blocked show at once.
          var status = verdictOf(cached[id]) === 'ALLOW' ? 'checking' : 'ok';
          state.rows[id] = Object.assign({}, cached[id], { enabled: state.rows[id].enabled, iconUrl: state.rows[id].iconUrl || cached[id].iconUrl, status: status });
        });
        if (Object.keys(cached).length) render();

        return Promise.all([fetchBatchResults(ids).catch(function () { return { _st: 'offline' }; }), readScanRecords(ids)]);
      }).then(function (res) {
        var batch = res[0], records = res[1];
        var needScan = [];

        if (batch && batch._st) {
          // Whole batch failed: keep whatever we had, surface a banner.
          var anyOk = Object.keys(state.rows).some(function (id) { return state.rows[id].status === 'ok'; });
          Object.keys(state.rows).forEach(function (id) {
            var r = state.rows[id];
            if (r.status !== 'checking') return;
            r.status = verdictOf(r) === 'ALLOW' ? 'unconfirmed' : batch._st;
          });
          showError(batch._st === 'offline' ? "Can't reach extensionshield.com. Check your connection."
            : batch._st === 'unavailable' ? 'extensionshield.com is temporarily unavailable.'
            : 'Could not load scan results.', true);
          if (anyOk) state.lastCheckedAt = Date.now();
          render();
          return;
        }

        ids.forEach(function (id) {
          var p = batch[id];
          var row = state.rows[id];
          if (p && !p._st) {
            p._st = 'ok';
            state.rows[id] = rowFromPayload(p, row);
            writeCache(state.rows[id]);
          } else if (p && p._st === 'not_found') {
            var rec = records[id];
            if (rec && rec.state && rec.state !== 'ok' && rec.state !== 'not_found' && Date.now() - (rec.t || 0) < 10 * 60 * 1000) {
              row.status = rec.state;              // background is already on it
            } else {
              row.status = 'queued';
              needScan.push(id);
            }
          } else if (p && p._st) {
            row.status = p._st;
          } else if (row.status === 'checking') {
            row.status = 'error';
          }
        });

        state.lastCheckedAt = Date.now();
        render();
        if (needScan.length) requestScan(needScan);
      });
    }).catch(function (err) {
      showError('Cannot read installed extensions: ' + (err && err.message ? err.message : 'unknown error'), true);
    }).then(function () {
      if (rescanBtn) rescanBtn.classList.remove('is-busy');
    });
  }

  if (rescanBtn) {
    rescanBtn.addEventListener('click', function () {
      toast('Refreshing results…');
      loadExtensions(true);
    });
  }

  /* ═══════════════════════════════════════════════════════════════════════
     First run: management permission
     ═══════════════════════════════════════════════════════════════════════ */
  function hasManagement() {
    return new Promise(function (resolve) {
      chrome.permissions.contains({ permissions: ['management'] }, function (ok) { resolve(!!ok); });
    });
  }

  function showOnboarding() {
    setView('onboarding');
    onboarding.hidden = false;
    summaryEl.hidden = true;
    rowsEl.innerHTML = '';
    emptyState.hidden = true;
    filterEmpty.hidden = true;
    if (rescanBtn) rescanBtn.hidden = true;
  }

  if (grantBtn) {
    grantBtn.addEventListener('click', function () {
      onboardingError.hidden = true;
      grantBtn.disabled = true;
      chrome.permissions.request({ permissions: ['management'] }, function (granted) {
        grantBtn.disabled = false;
        if (chrome.runtime.lastError || !granted) {
          onboardingError.textContent = 'Permission not granted. You can still check any extension by URL.';
          onboardingError.hidden = false;
          return;
        }
        state.hasPermission = true;
        onboarding.hidden = true;
        sendToBackground({ action: 'permissionGranted' });
        loadExtensions(false);
      });
    });
  }

  /* ═══════════════════════════════════════════════════════════════════════
     Check a URL / name
     ═══════════════════════════════════════════════════════════════════════ */
  function extractExtensionIdFromInput(value) {
    var s = (value || '').trim();
    if (!s) return null;
    var m = s.match(/chromewebstore\.google\.com\/detail\/(?:[^/]+\/)?([a-p]{32})/i);
    if (m) return m[1].toLowerCase();
    m = s.match(/chrome\.google\.com\/webstore\/detail\/(?:[^/]+\/)?([a-p]{32})/i);
    if (m) return m[1].toLowerCase();
    if (/^[a-p]{32}$/i.test(s)) return s.toLowerCase();
    m = s.match(/\b([a-p]{32})\b/i);
    return m ? m[1].toLowerCase() : null;
  }

  function setScanMessage(msg, type) {
    scanUrlMessage.textContent = msg || '';
    scanUrlMessage.className = 'scan-message' + (type ? ' ' + type : '');
  }

  function setScanBusy(busy) {
    scanSearchContainer.classList.toggle('is-busy', !!busy);
    scanUrlSubmit.disabled = !!busy;
    scanUrlSubmit.innerHTML = busy
      ? '<span class="spinner" aria-hidden="true"></span>'
      : '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" width="16" height="16" aria-hidden="true"><circle cx="11" cy="11" r="8"/><path d="M21 21l-4.35-4.35"/></svg>';
  }

  function showScanRows(rows) {
    scanResultRows.innerHTML = '';
    rows.forEach(function (r) { scanResultRows.appendChild(buildRow(r, { hideVersion: true })); });
    scanResultRows.hidden = rows.length === 0;
    scanHint.hidden = rows.length !== 0;
  }

  var urlPoll = null;
  function pollUntilDone(extId, base) {
    var attempts = 0;
    clearInterval(urlPoll);
    urlPoll = setInterval(function () {
      attempts++;
      if (attempts > 40) {
        clearInterval(urlPoll);
        showScanRows([Object.assign({}, base, { status: 'timeout' })]);
        setScanMessage('The scan is taking longer than usual. Open it on the site to keep watching.', 'error');
        return;
      }
      fetch(API + '/api/scan/status/' + encodeURIComponent(extId))
        .then(function (res) { return res.ok ? res.json() : {}; })
        .then(function (st) {
          if (st.status === 'completed' || st.scanned) {
            clearInterval(urlPoll);
            return fetchResults(extId).then(function (p) {
              if (p._st === 'ok') {
                var row = rowFromPayload(p, base);
                row.iconUrl = API + '/api/scan/icon/' + encodeURIComponent(extId);
                showScanRows([row]);
                setScanMessage('Scan complete. Click the result to see every finding.', 'success');
              }
            });
          }
          if (st.status === 'error' || st.status === 'failed') {
            clearInterval(urlPoll);
            showScanRows([Object.assign({}, base, { status: 'error' })]);
            setScanMessage('The scan failed. Try again or open it on the site.', 'error');
          }
        }).catch(function () {});
    }, 3000);
  }

  function checkById(extId, rawUrl) {
    var base = { id: extId, name: '', version: '', enabled: true, iconUrl: null };
    setScanBusy(true);
    setScanMessage('Looking up ' + extId + '…');
    showScanRows([Object.assign({}, base, { status: 'checking' })]);

    fetchResults(extId).then(function (p) {
      if (p._st === 'ok') {
        var row = rowFromPayload(p, base);
        row.iconUrl = API + '/api/scan/icon/' + encodeURIComponent(extId);
        showScanRows([row]);
        setScanMessage('', '');
        setScanBusy(false);
        return;
      }
      if (p._st === 'not_found') {
        setScanMessage('Not scanned yet — starting a scan. Most finish in under a minute.');
        showScanRows([Object.assign({}, base, { status: 'scanning' })]);
        var body = { url: (rawUrl && /chromewebstore\.google\.com\/detail\//i.test(rawUrl)) ? rawUrl : 'https://chromewebstore.google.com/detail/x/' + extId };
        return fetch(API + '/api/scan/trigger', {
          method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body)
        }).then(function (res) {
          if (res.status === 429) {
            showScanRows([Object.assign({}, base, { status: 'rate_limited' })]);
            setScanMessage('Scan limit reached. Try again in a minute.', 'error');
            setScanBusy(false);
            return;
          }
          if (!res.ok) throw new Error('trigger failed');
          return res.json().then(function (t) {
            setScanBusy(false);
            if (t.status === 'completed' || t.already_scanned) return checkById(extId, rawUrl);
            pollUntilDone(extId, base);
          });
        }).catch(function () {
          setScanBusy(false);
          showScanRows([Object.assign({}, base, { status: 'error' })]);
          setScanMessage('Could not start the scan. Try it on extensionshield.com.', 'error');
        });
      }
      setScanBusy(false);
      showScanRows([Object.assign({}, base, { status: p._st === 'offline' ? 'offline' : 'unavailable' })]);
      setScanMessage(p._st === 'offline' ? "Can't reach extensionshield.com. Check your connection." : 'extensionshield.com is temporarily unavailable.', 'error');
    });
  }

  function checkByName(query) {
    setScanBusy(true);
    setScanMessage('Searching scanned extensions for “' + query + '”…');
    searchScans(query).then(function (list) {
      setScanBusy(false);
      if (list === null) { setScanMessage("Can't reach extensionshield.com. Check your connection.", 'error'); return; }
      if (!list.length) {
        showScanRows([]);
        setScanMessage('No scanned extension matches that name. Paste the Web Store link to scan it.', 'error');
        return;
      }
      var rows = list.map(function (s) {
        var id = s.extension_id || s.id;
        var row = rowFromPayload(s, { id: id, name: s.extension_name || id, enabled: true, iconUrl: id ? API + '/api/scan/icon/' + encodeURIComponent(id) : null });
        return row;
      });
      showScanRows(rows);
      setScanMessage(rows.length + ' match' + (rows.length === 1 ? '' : 'es') + ' in our scan database', 'success');
    });
  }

  scanForm.addEventListener('submit', function (e) {
    e.preventDefault();
    var raw = (scanUrlInput.value || '').trim();
    if (!raw) { setScanMessage('Paste a Chrome Web Store link, an extension ID, or a name.', 'error'); scanUrlInput.focus(); return; }
    clearInterval(urlPoll);
    var extId = extractExtensionIdFromInput(raw);
    if (extId) return checkById(extId, raw);
    if (/^https?:\/\//i.test(raw) || /\.[a-z]{2,}\//i.test(raw)) {
      setScanMessage('That does not look like a Chrome Web Store link. It should contain a 32-letter extension ID.', 'error');
      return;
    }
    checkByName(raw);
  });

  /* ═══════════════════════════════════════════════════════════════════════
     Boot
     ═══════════════════════════════════════════════════════════════════════ */
  initTheme();
  try {
    var manifest = chrome.runtime.getManifest && chrome.runtime.getManifest();
    if (manifest && manifest.version && footerMeta) footerMeta.textContent = 'v' + manifest.version;
  } catch (e) { /* not fatal */ }

  hasManagement().then(function (ok) {
    state.hasPermission = ok;
    if (!ok) return showOnboarding();
    onboarding.hidden = true;
    return loadExtensions(false);
  });
})();
