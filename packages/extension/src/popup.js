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
  var SCAN_KEY_PREFIX = 'es_scan_';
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
     Risk mapping (shared with background.js; covered by tests/extension)
     ═══════════════════════════════════════════════════════════════════════ */
  function riskLevelFromScore(score) {
    if (score == null) return null;
    if (score >= 75) return 'LOW';
    if (score >= 50) return 'MEDIUM';
    return 'HIGH';
  }

  function riskDisplayLabel(level) {
    if (!level) return '—';
    var u = String(level).toUpperCase();
    if (u === 'LOW' || u === 'NONE') return 'Safe';
    if (u === 'MED' || u === 'MEDIUM' || u === 'MODERATE') return 'Review';
    if (u === 'HIGH' || u === 'CRITICAL') return 'Not safe';
    return level;
  }

  function riskColorClass(level) {
    if (!level) return 'r-unk';
    var u = String(level).toUpperCase();
    if (u === 'LOW' || u === 'NONE') return 'r-safe';
    if (u === 'MED' || u === 'MEDIUM' || u === 'MODERATE') return 'r-med';
    if (u === 'HIGH' || u === 'CRITICAL') return 'r-high';
    return 'r-unk';
  }

  function riskBucket(row) {
    if (row.status !== 'ok') return 'unk';
    var c = riskColorClass(row.riskLevel);
    return c === 'r-safe' ? 'safe' : c === 'r-med' ? 'med' : c === 'r-high' ? 'high' : 'unk';
  }

  var SIGNAL_THRESHOLDS = { HIGH: 49, WARN: 74 };

  function signalFromScore(score) {
    if (score == null || isNaN(score)) return { level: 'unknown', label: '—' };
    if (score <= SIGNAL_THRESHOLDS.HIGH) return { level: 'high', label: 'Not safe' };
    if (score <= SIGNAL_THRESHOLDS.WARN) return { level: 'warn', label: 'Review' };
    return { level: 'ok', label: 'Safe' };
  }

  function extractScore(p) {
    var r = p && p.risk_and_signals && p.risk_and_signals.risk;
    if (typeof r === 'number') return Math.max(0, Math.min(100, Math.round(r)));
    var v = p && p.scoring_v2 && p.scoring_v2.overall_score;
    if (typeof v === 'number') return Math.max(0, Math.min(100, Math.round(v)));
    var l = p && p.overall_security_score;
    if (typeof l === 'number') return Math.max(0, Math.min(100, Math.round(l)));
    return null;
  }

  function extractSignals(p) {
    var signals = { security: null, privacy: null, gov: null };
    var ras = p && p.risk_and_signals && p.risk_and_signals.signals;
    if (ras) {
      if (typeof ras.security === 'number') signals.security = ras.security;
      if (typeof ras.privacy === 'number') signals.privacy = ras.privacy;
      if (typeof ras.gov === 'number') signals.gov = ras.gov;
      return signals;
    }
    var v2 = p && p.scoring_v2;
    if (v2) {
      if (typeof v2.security_score === 'number') signals.security = v2.security_score;
      if (typeof v2.privacy_score === 'number') signals.privacy = v2.privacy_score;
      if (typeof v2.governance_score === 'number') signals.gov = v2.governance_score;
    }
    return signals;
  }

  function resolveAuthoritativeRiskLevel(p) {
    var verdict = null;
    if (p && p.final_verdict) verdict = p.final_verdict;
    else if (p && p.governance_verdict) verdict = p.governance_verdict;
    else if (p && p.governance_bundle && p.governance_bundle.decision && p.governance_bundle.decision.final_verdict) {
      verdict = p.governance_bundle.decision.final_verdict;
    } else if (p && p.scoring_v2 && p.scoring_v2.decision) {
      verdict = p.scoring_v2.decision;
    }

    var normalized = verdict && String(verdict).toUpperCase();
    if (normalized === 'BLOCK') return 'HIGH';
    if (normalized === 'NEEDS_REVIEW') return 'MEDIUM';
    return null;
  }

  function extractRiskLevel(p) {
    var verdictRisk = resolveAuthoritativeRiskLevel(p);
    if (verdictRisk) return verdictRisk;

    if (p && p.risk_and_signals && typeof p.risk_and_signals.risk === 'number') {
      return riskLevelFromScore(p.risk_and_signals.risk);
    }
    if (p && p.scoring_v2 && p.scoring_v2.risk_level) {
      var rl = String(p.scoring_v2.risk_level).toUpperCase();
      if (rl === 'CRITICAL') return 'HIGH';
      if (rl === 'NONE') return 'LOW';
      return rl;
    }
    var lr = p && (p.overall_risk || p.risk_level);
    if (lr) {
      var u = String(lr).toUpperCase();
      if (u === 'CRITICAL') return 'HIGH';
      if (u === 'NONE') return 'LOW';
      return u;
    }
    var score = extractScore(p);
    return riskLevelFromScore(score);
  }

  function extractFindings(p) {
    var t = p && p.risk_and_signals && p.risk_and_signals.total_findings;
    if (typeof t === 'number') return t;
    t = p && p.total_findings;
    if (typeof t === 'number') return t;
    return null;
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
    var score = extractScore(p);
    var riskLevel = extractRiskLevel(p);
    if (!riskLevel && score != null) riskLevel = riskLevelFromScore(score);
    var sig = extractSignals(p);
    return {
      id: base.id,
      name: base.name || extractName(p) || base.id,
      version: base.version || '',
      enabled: base.enabled !== false,
      iconUrl: base.iconUrl || null,
      score: score,
      riskLevel: riskLevel,
      signals: {
        security: signalFromScore(sig.security),
        privacy: signalFromScore(sig.privacy),
        governance: signalFromScore(sig.gov)
      },
      findings: extractFindings(p),
      url: extractReportUrl(p, base.id),
      status: 'ok',
      checkedAt: Date.now()
    };
  }

  /* ═══════════════════════════════════════════════════════════════════════
     Storage: result cache + background scan records
     ═══════════════════════════════════════════════════════════════════════ */
  function cacheKey(id, ver) { return 'es:' + id + ':' + (ver || ''); }

  function readCache(exts) {
    return new Promise(function (resolve) {
      var keys = exts.map(function (e) { return cacheKey(e.id, e.version); });
      chrome.storage.local.get(keys, function (r) {
        var out = {};
        if (chrome.runtime.lastError || !r) return resolve(out);
        exts.forEach(function (e) {
          var hit = r[cacheKey(e.id, e.version)];
          if (hit && hit.t && Date.now() - hit.t < CACHE_TTL && hit.d) out[e.id] = hit.d;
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
      if (a.score != null && b.score != null && a.score !== b.score) return a.score - b.score;
      return String(a.name).localeCompare(String(b.name));
    });
    return list;
  }

  function pillFor(row) {
    var pill;
    if (row.status === 'ok') {
      pill = el('span', 'risk-pill ' + riskColorClass(row.riskLevel));
      if (row.score != null) {
        pill.appendChild(el('span', 'risk-score', String(row.score)));
        pill.appendChild(el('span', 'risk-sep', '·'));
      }
      pill.appendChild(el('span', 'risk-label', riskDisplayLabel(row.riskLevel)));
      pill.title = row.score != null ? 'Overall score ' + row.score + '/100' : '';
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
    not_found: 'Not scanned yet'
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
    var chipNames = { all: 'all extensions', high: 'rated not safe', med: 'need review', safe: 'rated safe', unk: 'pending or unavailable' };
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
    if (rec.state === 'ok' && rec.payload) {
      state.rows[id] = rowFromPayload(rec.payload, row);
      writeCache(state.rows[id]);
    } else if (rec.state) {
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
          iconUrl: getIconUrl(e), score: null, riskLevel: null, signals: null, findings: null,
          url: progressUrl(e.id), status: 'checking'
        };
      });
      render();
      if (!exts.length) { if (rescanBtn) rescanBtn.classList.remove('is-busy'); return; }

      var ids = exts.map(function (e) { return e.id; });
      var pre = force ? clearCache(exts).then(function () { return {}; }) : readCache(exts);

      return pre.then(function (cached) {
        Object.keys(cached).forEach(function (id) {
          if (state.rows[id]) state.rows[id] = Object.assign({}, cached[id], { enabled: state.rows[id].enabled, iconUrl: state.rows[id].iconUrl || cached[id].iconUrl, status: 'ok' });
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
            if (state.rows[id].status === 'checking') state.rows[id].status = batch._st;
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
