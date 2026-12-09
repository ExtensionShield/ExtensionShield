/* ExtensionShield popup */
(function () {
  'use strict';

  var API = 'https://extensionshield.com';
  var CACHE_TTL = 6 * 3600 * 1000;
  var WEBSTORE_URL_PREFIX = 'https://chromewebstore.google.com/detail/x/';
  var SCAN_POLL_INTERVAL = 3000;
  var SCAN_POLL_MAX = 60;
  var BATCH_DELAY_MS = 1500;

  var rows = document.getElementById('rows');
  var statusEl = document.getElementById('status');
  var statusTxt = document.getElementById('statusText');
  var errorBar = document.getElementById('errorBar');
  var extCountText = document.getElementById('extCountText');
  var appInner = document.querySelector('.app-inner');

  var themeToggle = document.getElementById('themeToggle');
  var THEME_KEY = 'es:theme';

  function applyTheme(theme) {
    var isDark = theme === 'dark';
    document.documentElement.classList.toggle('dark', isDark);
    document.body.classList.toggle('dark', isDark);
    var meta = document.querySelector('meta[name="color-scheme"]');
    if (meta) meta.setAttribute('content', isDark ? 'dark' : 'light');
  }

  function initTheme() {
    chrome.storage.local.get([THEME_KEY], function (r) {
      var theme = (r[THEME_KEY] || 'light');
      applyTheme(theme);
    });
  }

  if (themeToggle) {
    themeToggle.addEventListener('click', function () {
      var isDark = document.body.classList.contains('dark');
      var next = isDark ? 'light' : 'dark';
      chrome.storage.local.set({ [THEME_KEY]: next }, function () {
        applyTheme(next);
      });
    });
  }

  var tabExtensions = document.getElementById('tabExtensions');
  var tabScanUrl = document.getElementById('tabScanUrl');
  var paneExtensions = document.getElementById('paneExtensions');
  var paneScanUrl = document.getElementById('paneScanUrl');

  function switchTab(tabName) {
    if (appInner) appInner.setAttribute('data-tab', tabName);
    if (tabName === 'extensions') {
      tabExtensions.classList.add('active');
      tabScanUrl.classList.remove('active');
      paneExtensions.classList.add('active');
      paneScanUrl.classList.remove('active');
    } else {
      tabScanUrl.classList.add('active');
      tabExtensions.classList.remove('active');
      paneScanUrl.classList.add('active');
      paneExtensions.classList.remove('active');
    }
  }

  if (tabExtensions) {
    tabExtensions.addEventListener('click', function () {
      chrome.permissions.contains({ permissions: ["management"] }, function(hasPerm) {
        if (!hasPerm) {
          chrome.permissions.request({ permissions: ["management"] }, function(granted) {
            if (granted) scan(false);
          });
        }
      });
      switchTab('extensions');
    });
  }
  if (tabScanUrl) tabScanUrl.addEventListener('click', function () { switchTab('scanurl'); });

  var scanUrlInput = document.getElementById('scanUrlInput');
  var scanUrlSubmit = document.getElementById('scanUrlSubmit');
  var scanUrlMessage = document.getElementById('scanUrlMessage');
  var scanResultsContent = document.getElementById('scanResultsContent');
  var scanResultRows = document.getElementById('scanResultRows');
  var scanSearchContainer = document.getElementById('scanSearchContainer');

  function extractExtensionIdFromInput(value) {
    var s = (value || '').trim();
    if (!s) return null;
    var m = s.match(/chromewebstore\.google\.com\/detail\/[^/]+\/([a-z]{32})/i);
    if (m) return m[1];
    if (/^[a-z]{32}$/i.test(s)) return s;
    m = s.match(/([a-z]{32})/i);
    return m ? m[1] : null;
  }

  function setScanUrlMessage(msg, type) {
    if (!scanUrlMessage) return;
    scanUrlMessage.textContent = msg || '';
    scanUrlMessage.className = 'scan-url-message' + (type ? ' ' + type : '');
  }

  function setScanSearchLoading(loading) {
    if (scanSearchContainer) {
      if (loading) {
        scanSearchContainer.classList.add('scanning');
        if (scanUrlSubmit) scanUrlSubmit.innerHTML = '<span class="scan-btn-spinner"></span>';
      } else {
        scanSearchContainer.classList.remove('scanning');
        if (scanUrlSubmit) scanUrlSubmit.innerHTML = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="11" cy="11" r="8"></circle><path d="M21 21l-4.35-4.35"></path></svg>';
      }
    }
  }

  function renderScanResult(data) {
    if (!scanResultRows || !scanResultsContent) return;
    scanResultsContent.hidden = false;
    scanResultRows.innerHTML = '';

    var tr = document.createElement('tr');
    if (data.url) {
      tr.setAttribute('data-url', data.url);
      tr.classList.add('row-clickable');
    }

    var extHtml = '<div class="ext-cell">';
    if (data.iconUrl) {
      extHtml += '<img class="ext-icon" src="' + esc(data.iconUrl) + '" alt="" width="20" height="20">';
    } else {
      extHtml += '<span class="ext-icon ext-icon-placeholder" aria-hidden="true"><svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="4" width="16" height="16" rx="3"/></svg></span>';
    }
    extHtml += '<span class="ext-name" title="' + esc(data.name) + '">' + esc(data.name) + '</span>';
    extHtml += '</div>';

    var pillHtml = renderDecisionCell(data);

    var evHtml = '';
    if (data.status === 'scanning') {
      evHtml = '<div class="evidence-cell"><span class="scanning-text">—</span></div>';
    } else if (data.status === 'ok' && data.findings != null) {
      evHtml = '<div class="evidence-cell"><span class="finding-count">' + data.findings + ' finding' + (data.findings !== 1 ? 's' : '') + '</span></div>';
    } else {
      evHtml = '<div class="evidence-cell"><span class="finding-count">—</span></div>';
    }

    tr.innerHTML = '<td>' + extHtml + '</td><td style="text-align:center">' + pillHtml + '</td><td>' + evHtml + '</td>';
    scanResultRows.appendChild(tr);

    tr.addEventListener('click', function (event) {
      if (event.target.closest('details')) return;
      var url = this.getAttribute('data-url');
      if (url) chrome.tabs.create({ url: url });
    });
  }

  function handleScanUrlSubmit() {
    var raw = scanUrlInput && scanUrlInput.value ? scanUrlInput.value.trim() : '';

    if (raw) {
      var isIdOnly = /^[a-z]{32}$/i.test(raw);
      if (!isIdOnly) {
        // If not a simple ID, validate as URL
        if (!raw.startsWith('http://') && !raw.startsWith('https://')) {
          raw = 'https://' + raw;
        }
        try {
          new URL(raw);
        } catch {
          alert("Invalid URL");
          return;
        }
      }
    }

    var extId = extractExtensionIdFromInput(raw);
    if (!extId) {
      setScanUrlMessage('Enter a Chrome Web Store URL.', 'error');
      return;
    }

    setScanUrlMessage('Scanning…', '');
    setScanSearchLoading(true);
    if (scanResultsContent) scanResultsContent.hidden = true;

    renderScanResult({
      name: extId,
      iconUrl: null,
      status: 'scanning',
      findings: null,
      url: API + '/scan/results/' + encodeURIComponent(extId)
    });

    fetchResults(extId).then(function (p) {
      if (p._st === 'ok') {
        var result = fromScanPayload(p, extId);
        renderScanResult(result);
        setScanUrlMessage('', '');
        setScanSearchLoading(false);
        return;
      }

      if (p._st === 'not_found') {
        setScanUrlMessage('Starting scan…', '');
        return triggerScan(extId).then(function (triggerResult) {
          if (triggerResult.status === 'error') {
            setScanUrlMessage('Could not start scan. Try on the website.', 'error');
            setScanSearchLoading(false);
            return;
          }
          if (triggerResult.status === 'completed' || triggerResult.already_scanned) {
            return fetchResults(extId).then(function (p2) {
              var result = fromScanPayload(p2, extId);
              renderScanResult(result);
              setScanUrlMessage('', '');
              setScanSearchLoading(false);
            });
          }
          setScanUrlMessage('Scan in progress…', '');
          return waitForScan(extId).then(function (p2) {
            setScanSearchLoading(false);
            if (p2._st === 'timeout') {
              setScanUrlMessage('Scan is taking longer. Check again soon.', 'error');
              renderScanResult({
                name: extId, iconUrl: null,
                status: 'timeout', findings: null,
                url: API + '/scan/progress/' + encodeURIComponent(extId)
              });
              return;
            }
            if (p2._st === 'error') {
              setScanUrlMessage('Scan failed. Try again.', 'error');
              return;
            }
            var result = fromScanPayload(p2, extId);
            renderScanResult(result);
            setScanUrlMessage('', '');
          });
        });
      }

      setScanUrlMessage('Could not fetch results.', 'error');
      setScanSearchLoading(false);
    }).catch(function () {
      setScanUrlMessage('Network error. Check your connection.', 'error');
      setScanSearchLoading(false);
    });
  }

  function fromScanPayload(p, extId) {
    var name = (p && (p.extension_name || (p.metadata && (p.metadata.title || p.metadata.name)) || (p.manifest && p.manifest.name))) || extId;
    var iconUrl = extractIconUrl(p);
    return {
      id: extId,
      name: name,
      iconUrl: iconUrl,
      ...ScanDecision.read(p),
      url: extractReportUrl(p, extId),
      status: p._st || 'ok'
    };
  }

  function extractIconUrl(p) {
    if (!p) return null;
    var m = p.metadata;
    if (m) {
      if (m.icon_url) return m.icon_url;
      if (m.icon_128) return m.icon_128;
      if (m.icon_48) return m.icon_48;
      if (m.icons && m.icons.length) return m.icons[0].url || m.icons[0];
    }
    if (p.icon_url) return p.icon_url;
    if (p.icons && p.icons.length) return (p.icons[0] && p.icons[0].url) ? p.icons[0].url : p.icons[0];
    return null;
  }

  if (scanUrlSubmit) {
    scanUrlSubmit.addEventListener('click', handleScanUrlSubmit);
  }
  if (scanUrlInput) {
    scanUrlInput.addEventListener('keydown', function (e) {
      if (e.key === 'Enter') {
        e.preventDefault();
        handleScanUrlSubmit();
      }
    });
  }

  function delay(ms) {
    return new Promise(function (resolve) { setTimeout(resolve, ms); });
  }

  function esc(s) {
    var d = document.createElement('div');
    d.textContent = s;
    return d.innerHTML;
  }

  function getIconUrl(ext) {
    var icons = ext && ext.icons;
    if (!icons || !icons.length) return null;
    var url32 = null, url48 = null, urlAny = null;
    for (var i = 0; i < icons.length; i++) {
      var s = icons[i].size;
      var u = icons[i].url;
      if (!u) continue;
      if (s === 32) url32 = u;
      else if (s === 48) url48 = u;
      if (!urlAny) urlAny = u;
    }
    return url32 || url48 || urlAny;
  }

  function renderDecisionCell(data) {
    if (data.status === 'scanning') {
      return '<span class="risk-pill r-scanning"><span class="pill-spinner"></span></span>';
    }
    if (data.status === 'unconfirmed') {
      return '<span class="risk-pill r-unk">ALLOW · Unconfirmed</span>'
        + '<div class="decision-caveat">Could not confirm the saved decision with ExtensionShield.</div>';
    }
    var verdict = data.decision?.verdict;
    var presentation = {
      ALLOW: ['ALLOW', 'r-safe'],
      NEEDS_REVIEW: ['NEEDS REVIEW', 'r-med'],
      BLOCK: ['BLOCK', 'r-high']
    };
    var [label, color] = presentation[verdict] || ['Decision unavailable', 'r-unk'];
    var caveat = ScanDecision.versionCaveat(data.scannedVersion, data.version);
    var html = '<span class="risk-pill ' + (caveat ? 'r-unk' : color) + '">' + esc(label) + '</span>';
    if (data.status !== 'ok') return html;
    if (caveat) html += '<div class="decision-caveat">' + esc(caveat) + '</div>';
    if (data.score != null) html += '<div class="decision-score">Score ' + data.score + '/100</div>';

    var coverageLabel = { limited: 'Limited coverage', partial: 'Partial coverage', full: 'Code analysis ran' };
    var details = [
      ...(data.decision?.authority ? ['Decision basis: ' + data.decision.authority.replace(/_/g, ' ')] : []),
      ...(data.decision?.reasons || []),
      ...(data.coverage?.reasons || []),
      ...(data.coverage?.incomplete ? ['Stored decision evidence is incomplete.'] : [])
    ].filter(Boolean);
    // Keep the coverage status visible even when the detailed reasons are collapsed.
    if (data.coverage) html += '<div class="decision-caveat">' + esc(coverageLabel[data.coverage.level]) + '</div>';
    if (details.length) {
      html += '<details class="decision-details"><summary>Decision details</summary><ul>'
        + [...new Set(details)].map(function (detail) { return '<li>' + esc(detail) + '</li>'; }).join('')
        + '</ul></details>';
    }
    return html;
  }

  function extractReportUrl(p, extId) {
    var slug = p && (p.slug || p.extension_slug);
    if (!slug || typeof slug !== 'string' || !slug.trim()) {
      // Generate slug from extension name for prettier URLs
      var extName = p && (p.extension_name || (p.metadata && (p.metadata.title || p.metadata.name)) || (p.manifest && p.manifest.name));
      if (extName && typeof extName === 'string' && extName.trim()) {
        slug = extName.toLowerCase()
          .replace(/[:\-–—_/\\|]+/g, '-')
          .replace(/[^a-z0-9\s-]/g, '')
          .replace(/\s+/g, '-')
          .replace(/-+/g, '-')
          .replace(/^-+|-+$/g, '');
      }
    }
    var id = (slug && typeof slug === 'string' && slug.trim()) ? slug : extId;
    return API + '/scan/results/' + encodeURIComponent(id);
  }

  function cacheKey(id, ver) { return 'es:' + ScanDecision.storageRevision + ':' + id + ':' + (ver || ''); }

  function getCache(id, ver) {
    return new Promise(function (resolve) {
      var k = cacheKey(id, ver);
      chrome.storage.local.get([k], function (r) {
        if (chrome.runtime.lastError || !r[k] || !r[k].t) return resolve(null);
        if (Date.now() - r[k].t > CACHE_TTL) return resolve(null);
        resolve(ScanDecision.hasDecisionProjection(r[k].d) ? r[k].d : null);
      });
    });
  }

  function setCache(id, ver, data) {
    var o = {}; o[cacheKey(id, ver)] = { t: Date.now(), d: data };
    chrome.storage.local.set(o);
  }

  function fetchResults(extId, options) {
    var url = API + '/api/scan/results/' + encodeURIComponent(extId);
    return fetch(url, options).then(function (res) {
      if (res.status === 404) return { _st: 'not_found' };
      if (!res.ok) return { _st: 'error' };
      return res.json().then(function (j) { j._st = 'ok'; return j; });
    }).catch(function () { return { _st: 'error' }; });
  }

  function triggerScan(extId) {
    var webstoreUrl = WEBSTORE_URL_PREFIX + encodeURIComponent(extId);
    return fetch(API + '/api/scan/trigger', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: webstoreUrl })
    }).then(function (res) {
      if (!res.ok) return { status: 'error' };
      return res.json();
    }).catch(function () { return { status: 'error' }; });
  }

  function pollScanStatus(extId) {
    return fetch(API + '/api/scan/status/' + encodeURIComponent(extId))
      .then(function (res) {
        if (!res.ok) return { status: 'unknown' };
        return res.json();
      })
      .catch(function () { return { status: 'unknown' }; });
  }

  function waitForScan(extId) {
    return new Promise(function (resolve) {
      var attempts = 0;
      function check() {
        attempts++;
        if (attempts > SCAN_POLL_MAX) {
          return resolve({ _st: 'timeout' });
        }
        pollScanStatus(extId).then(function (st) {
          if (st.status === 'completed' || st.scanned) {
            fetchResults(extId).then(resolve);
          } else if (st.status === 'error' || st.status === 'failed') {
            resolve({ _st: 'error' });
          } else {
            setTimeout(check, SCAN_POLL_INTERVAL);
          }
        });
      }
      check();
    });
  }

  function processExt(ext, force, onUpdate) {
    var id = ext.id, ver = ext.version || '';
    var iconUrl = getIconUrl(ext);

    function fromPayload(p) {
      return {
        id: id,
        name: ext.name || id,
        version: ver,
        iconUrl: iconUrl,
        ...ScanDecision.read(p),
        url: extractReportUrl(p, id),
        status: p._st || 'ok'
      };
    }

    function doFetchAndMaybeScan() {
      return fetchResults(id).then(function (p) {
        if (p._st === 'not_found') {
          var scanning = fromPayload(p);
          scanning.status = 'scanning';
          if (onUpdate) onUpdate(scanning);
          return triggerScan(id).then(function (triggerResult) {
            if (triggerResult.status === 'completed' || triggerResult.already_scanned) {
              return fetchResults(id).then(function (p2) {
                var row = fromPayload(p2);
                if (row.status === 'ok') setCache(id, ver, row);
                return row;
              });
            }
            if (triggerResult.status === 'error') {
              return fromPayload({ _st: 'not_found' });
            }
            return waitForScan(id).then(function (p2) {
              var row = fromPayload(p2);
              if (row.status === 'ok') setCache(id, ver, row);
              return row;
            });
          });
        }
        var row = fromPayload(p);
        if (row.status === 'ok') setCache(id, ver, row);
        return row;
      });
    }

    if (!force) {
      return getCache(id, ver).then(function (cached) {
        if (!cached) return doFetchAndMaybeScan();
        if (cached.decision?.verdict !== 'ALLOW') return cached;

        return fetchResults(id, { cache: 'no-store', signal: AbortSignal.timeout(5000) }).then(function (payload) {
          if (payload._st === 'error') return { ...cached, status: 'unconfirmed', score: null, findings: null };
          var row = fromPayload(payload);
          if (row.status === 'ok') setCache(id, ver, row);
          return row;
        });
      });
    }
    return doFetchAndMaybeScan();
  }

  function showStatus(txt) {
    statusEl.hidden = false;
    statusTxt.textContent = txt;
    errorBar.hidden = true;
  }
  function hideStatus() { statusEl.hidden = true; }
  function showError(msg) { errorBar.textContent = msg; errorBar.hidden = false; }
  function updateProgress(done, total) {
    statusTxt.textContent = 'Scanning ' + done + '/' + total + '…';
  }

  var currentData = [];

  function render(data) {
    currentData = data;
    if (extCountText) extCountText.textContent = data.length;
    rows.innerHTML = '';

    if (data.length === 0) {
      rows.innerHTML = '<tr><td colspan="3" class="empty">No extensions found</td></tr>';
      return;
    }

    for (var i = 0; i < data.length; i++) {
      var d = data[i];
      var tr = document.createElement('tr');

      if (d.url) {
        tr.setAttribute('data-url', d.url);
        tr.classList.add('row-clickable');
      }

      var extHtml = '<div class="ext-cell">';
      if (d.iconUrl) {
        extHtml += '<img class="ext-icon" src="' + esc(d.iconUrl) + '" alt="" width="20" height="20">';
      }
      extHtml += '<span class="ext-name" title="' + esc(d.name) + '">' + esc(d.name) + '</span>';
      extHtml += '</div>';

      var pillHtml = renderDecisionCell(d);

      var evHtml = '';
      if (d.status === 'scanning') {
        evHtml = '<div class="evidence-cell"><span class="scanning-text">—</span></div>';
      } else if (d.status === 'ok' && d.findings != null) {
        evHtml = '<div class="evidence-cell"><span class="finding-count">' + d.findings + ' finding' + (d.findings !== 1 ? 's' : '') + '</span></div>';
      } else if (d.status === 'not_found' || d.status === 'timeout') {
        evHtml = '<div class="evidence-cell"><span class="finding-count">—</span></div>';
      } else {
        evHtml = '<div class="evidence-cell"><span class="finding-count" style="color:var(--high)">—</span></div>';
      }

      tr.innerHTML = '<td>' + extHtml + '</td><td style="text-align:center">' + pillHtml + '</td><td>' + evHtml + '</td>';
      rows.appendChild(tr);
    }

    bindRowClicks();
  }

  function bindRowClicks() {
    var clickable = rows.querySelectorAll('tr.row-clickable[data-url]');
    for (var j = 0; j < clickable.length; j++) {
      clickable[j].addEventListener('click', function (event) {
        if (event.target.closest('details')) return;
        var url = this.getAttribute('data-url');
        if (url) chrome.tabs.create({ url: url });
      });
    }
  }

  function scan(force) {
    chrome.permissions.contains({ permissions: ["management"] }, function(hasPerm) {
      if (!hasPerm) {
        showError("Management permission required. Click Extensions tab to grant.");
        render([]);
        return;
      }

      showStatus('Getting extensions…');

      chrome.runtime.sendMessage({ action: 'getAllExtensions' }, function (all) {
        if (chrome.runtime.lastError || !all) {
          chrome.management.getAll(function (fallbackAll) {
            if (chrome.runtime.lastError) {
              hideStatus();
              showError('Cannot access extensions: ' + (chrome.runtime.lastError.message || 'unknown'));
              return;
            }
            var selfId = chrome.runtime.id;
            var filtered = [];
            for (var j = 0; j < fallbackAll.length; j++) {
              if (!fallbackAll[j].permissions) fallbackAll[j].permissions = [];
              if (fallbackAll[j].type === 'extension' && fallbackAll[j].id !== selfId && fallbackAll[j].enabled) filtered.push(fallbackAll[j]);
            }
            runScanWithExtensions(filtered, force);
          });
          return;
        }

        var exts = [];
        for (var i = 0; i < all.length; i++) {
          if (!all[i].permissions) all[i].permissions = [];
          if (all[i].enabled) exts.push(all[i]);
        }
        runScanWithExtensions(exts, force);
      });
    });
  }

  function runScanWithExtensions(exts, force) {
    if (!exts || exts.length === 0) {
      hideStatus();
      render([]);
      return;
    }

      showStatus('Scanning 0/' + exts.length + '…');

      var results = [];
      for (var k = 0; k < exts.length; k++) {
        results.push({
          id: exts[k].id,
          name: exts[k].name || exts[k].id,
          version: exts[k].version || '',
          iconUrl: getIconUrl(exts[k]),
          score: null,
          findings: null,
          url: API + '/scan/results/' + encodeURIComponent(exts[k].id),
          status: 'scanning'
        });
      }
      render(results);

      var idx = 0;
      function nextExt() {
        if (idx >= exts.length) {
          results.sort(function (a, b) {
            if (a.status === 'scanning') return 1;
            if (b.status === 'scanning') return -1;
            if (a.score == null && b.score == null) return 0;
            if (a.score == null) return 1;
            if (b.score == null) return -1;
            return b.score - a.score;
          });
          hideStatus();
          render(results);
          return;
        }

        var ext = exts[idx];
        var extIdx = idx;
        idx++;
        updateProgress(extIdx, exts.length);

        processExt(ext, !!force, function onScanUpdate(partial) {
          results[extIdx] = partial;
          render(results);
        }).then(function (row) {
          results[extIdx] = row;
          render(results);
          updateProgress(extIdx + 1, exts.length);
          return delay(BATCH_DELAY_MS);
        }).then(function () {
          nextExt();
        }).catch(function () {
          results[extIdx] = {
            id: ext.id, name: ext.name || ext.id, version: ext.version || '',
            iconUrl: getIconUrl(ext),
            score: null,
            findings: null,
            url: API + '/scan/results/' + encodeURIComponent(ext.id),
            status: 'error'
          };
          render(results);
          delay(BATCH_DELAY_MS).then(function () { nextExt(); });
        });
      }

      nextExt();
  }

  initTheme();
  scan(false);
})();
