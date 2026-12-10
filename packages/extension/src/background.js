/* ExtensionShield service worker
 *
 * Owns the scan queue so work survives the popup closing:
 *   popup → { action: 'queueScans', extensionIds } → this worker triggers scans
 *   one at a time under the API's 6/min limit and writes progress to
 *   chrome.storage.local as "es_scan_<rev>_<id>" = { state, t, projection? },
 *   where projection is ScanDecision.read(payload): the served verdict,
 *   coverage and assessments, never a score.
 * The popup renders those records live via chrome.storage.onChanged.
 */
'use strict';

importScripts('scan-decision.js');

var API = 'https://extensionshield.com';
var TRIGGER_GAP_MS = 10500;      // API allows 6 triggers/min; leave headroom
var RATE_LIMIT_BACKOFF_MS = 61000;
var POLL_INTERVAL_MS = 3000;
var POLL_MAX_ATTEMPTS = 60;      // ~3 minutes
var KEEPALIVE_STEP_MS = 5000;    // extension API calls reset the SW idle timer
var RECORD_PREFIX = 'es_scan_' + ScanDecision.storageRevision + '_';
var QUEUE_KEY = 'es:queue';

/* ── Small utils ── */
function delay(ms) {
  return new Promise(function (resolve) { setTimeout(resolve, ms); });
}

/** Sleep while keeping the service worker alive (MV3 idles out after ~30 s). */
async function delayAlive(ms) {
  var end = Date.now() + ms;
  while (Date.now() < end) {
    await delay(Math.min(KEEPALIVE_STEP_MS, end - Date.now()));
    try { await chrome.runtime.getPlatformInfo(); } catch (e) { /* ignore */ }
  }
}

function recordKey(id) { return RECORD_PREFIX + id; }

async function setRecord(id, rec) {
  var o = {};
  o[recordKey(id)] = Object.assign({ t: Date.now() }, rec);
  await chrome.storage.local.set(o);
}

async function getRecord(id) {
  var r = await chrome.storage.local.get(recordKey(id));
  return r[recordKey(id)] || null;
}

function extractName(p) {
  return (p && (p.extension_name || (p.metadata && (p.metadata.title || p.metadata.name)) || (p.manifest && p.manifest.name))) || null;
}

/* ── Management helpers (permission is optional; never assume it) ── */
async function hasManagement() {
  try {
    return await chrome.permissions.contains({ permissions: ['management'] });
  } catch (e) { return false; }
}

async function getAllExtensions() {
  if (!(await hasManagement()) || !chrome.management) return [];
  var all = await chrome.management.getAll();
  var selfId = chrome.runtime.id;
  return all.filter(function (e) {
    if (!e.permissions) e.permissions = [];
    return e.type === 'extension' && e.id !== selfId;
  });
}

/* ── API ── */
async function fetchResults(extId) {
  try {
    var res = await fetch(API + '/api/scan/results/' + encodeURIComponent(extId), {
      headers: { 'X-Prefer-Soft-NotFound': 'true' }
    });
    if (res.status === 404) return { _st: 'not_found' };
    if (res.status === 503) return { _st: 'unavailable' };
    if (!res.ok) return { _st: 'error' };
    var j = await res.json();
    if (j && j._st === 'not_found') return { _st: 'not_found' };
    j._st = 'ok';
    return j;
  } catch (e) {
    return { _st: 'offline' };
  }
}

async function triggerScan(extId) {
  try {
    var res = await fetch(API + '/api/scan/trigger', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: 'https://chromewebstore.google.com/detail/x/' + encodeURIComponent(extId) })
    });
    if (res.status === 429) return { status: 'rate_limited' };
    if (res.status === 503) return { status: 'unavailable' };
    if (!res.ok) return { status: 'error' };
    return await res.json();
  } catch (e) {
    return { status: 'offline' };
  }
}

async function waitForScan(extId) {
  for (var i = 0; i < POLL_MAX_ATTEMPTS; i++) {
    await delayAlive(POLL_INTERVAL_MS);
    try {
      var res = await fetch(API + '/api/scan/status/' + encodeURIComponent(extId));
      if (res.ok) {
        var st = await res.json();
        if (st.status === 'completed' || st.scanned) return fetchResults(extId);
        if (st.status === 'error' || st.status === 'failed') return { _st: 'error' };
      }
    } catch (e) { /* retry */ }
  }
  return { _st: 'timeout' };
}

/* ── Scan one extension end-to-end, writing progress records ── */
async function scanExtension(extId) {
  await setRecord(extId, { state: 'scanning' });

  var result = await fetchResults(extId);

  if (result._st === 'not_found') {
    var trigger = await triggerScan(extId);

    if (trigger.status === 'rate_limited') {
      await setRecord(extId, { state: 'rate_limited' });
      await delayAlive(RATE_LIMIT_BACKOFF_MS);
      await setRecord(extId, { state: 'scanning' });
      trigger = await triggerScan(extId);
    }

    if (trigger.status === 'rate_limited' || trigger.status === 'unavailable' ||
        trigger.status === 'offline' || trigger.status === 'error') {
      await setRecord(extId, { state: trigger.status === 'offline' ? 'error' : trigger.status });
      return { extensionId: extId, scanned: false, error: trigger.status };
    }

    if (trigger.status === 'completed' || trigger.already_scanned) {
      result = await fetchResults(extId);
    } else {
      result = await waitForScan(extId);
    }
  }

  if (result._st === 'ok') {
    // Store only the decision projection; full reports stay on the website.
    await setRecord(extId, {
      state: 'ok',
      name: extractName(result),
      projection: ScanDecision.read(result)
    });
    return { extensionId: extId, scanned: true };
  }

  var state = result._st === 'offline' ? 'error' : (result._st || 'error');
  await setRecord(extId, { state: state });
  return { extensionId: extId, scanned: false, error: state };
}

/* ── Queue ── */
var queue = [];
var queueRunning = false;

async function persistQueue() {
  var o = {}; o[QUEUE_KEY] = queue.slice();
  await chrome.storage.local.set(o);
}

async function restoreQueue() {
  var r = await chrome.storage.local.get(QUEUE_KEY);
  var saved = r[QUEUE_KEY];
  if (Array.isArray(saved) && saved.length) {
    saved.forEach(function (id) { if (queue.indexOf(id) === -1) queue.push(id); });
  }
}

async function enqueue(ids) {
  var added = 0;
  for (var i = 0; i < ids.length; i++) {
    var id = ids[i];
    if (typeof id !== 'string' || !/^[a-p]{32}$/.test(id)) continue;
    if (queue.indexOf(id) !== -1) continue;
    queue.push(id);
    added++;
    await setRecord(id, { state: 'queued' });
  }
  await persistQueue();
  processQueue();
  return added;
}

async function processQueue() {
  if (queueRunning) return;
  queueRunning = true;
  try {
    while (queue.length) {
      var id = queue[0];
      try {
        await scanExtension(id);
      } catch (e) {
        await setRecord(id, { state: 'error' });
      }
      queue.shift();
      await persistQueue();
      await updateBadge();
      if (queue.length) await delayAlive(TRIGGER_GAP_MS);
    }
  } finally {
    queueRunning = false;
  }
}

/* ── Action badge: number of installed extensions whose verdict is Blocked ── */
async function updateBadge() {
  try {
    var exts = await getAllExtensions();
    if (!exts.length) return chrome.action.setBadgeText({ text: '' });
    var keys = exts.map(function (e) { return recordKey(e.id); });
    var recs = await chrome.storage.local.get(keys);
    var high = 0;
    keys.forEach(function (k) {
      var r = recs[k];
      var d = r && r.state === 'ok' && r.projection && r.projection.decision;
      if (d && d.verdict === 'BLOCK') high++;
    });
    await chrome.action.setBadgeBackgroundColor({ color: '#b91c1c' });
    await chrome.action.setBadgeText({ text: high ? String(high) : '' });
  } catch (e) { /* badge is best-effort */ }
}

/* ── Messages ── */
chrome.runtime.onMessage.addListener(function (msg, sender, sendResponse) {
  (async function () {
    switch (msg && msg.action) {
      case 'queueScans':
        return { queued: await enqueue(Array.isArray(msg.extensionIds) ? msg.extensionIds : []) };
      case 'permissionGranted':
        registerManagementListeners();
        return { ok: true };
      case 'setBadge':
        await chrome.action.setBadgeBackgroundColor({ color: '#b91c1c' });
        await chrome.action.setBadgeText({ text: msg.high ? String(msg.high) : '' });
        return { ok: true };
      case 'getAllExtensions':
        return await getAllExtensions();
      case 'scanExtension':
        return await scanExtension(msg.extensionId);
      case 'getScanResult': {
        var rec = await getRecord(msg.extensionId);
        if (!rec || rec.state !== 'ok' || !ScanDecision.hasDecisionProjection(rec.projection)) return null;
        return Object.assign({}, rec, {
          versionCaveat: ScanDecision.versionCaveat(rec.projection.scannedVersion, msg.installedVersion)
        });
      }
      default:
        return { error: 'Unknown action' };
    }
  })().then(sendResponse, function (err) {
    sendResponse({ error: err && err.message ? err.message : 'failed' });
  });
  return true;
});

/* ── Management events (only once the optional permission exists) ── */
var managementListenersRegistered = false;

function registerManagementListeners() {
  if (managementListenersRegistered) return;
  if (!chrome.management || !chrome.management.onInstalled) return;
  managementListenersRegistered = true;

  chrome.management.onInstalled.addListener(function (ext) {
    if (ext && ext.id !== chrome.runtime.id && ext.type === 'extension') {
      enqueue([ext.id]);
    }
  });
  chrome.management.onUninstalled.addListener(function (extId) {
    chrome.storage.local.remove(recordKey(extId));
    updateBadge();
  });
}

hasManagement().then(function (ok) { if (ok) registerManagementListeners(); });

if (chrome.permissions && chrome.permissions.onAdded) {
  chrome.permissions.onAdded.addListener(function (p) {
    if (p && p.permissions && p.permissions.indexOf('management') !== -1) registerManagementListeners();
  });
}

/* ── Resume any queued work after the worker restarts ── */
restoreQueue().then(function () { if (queue.length) processQueue(); });

chrome.runtime.onInstalled.addListener(function (details) {
  if (details && details.reason === 'install') {
    // First install: nothing to scan until the user grants the optional
    // management permission from the popup. Clear any stale badge.
    chrome.action.setBadgeText({ text: '' });
  }
});
