/* ExtensionShield service worker
 *
 * Owns the scan queue so work survives the popup closing:
 *   popup → { action: 'queueScans', extensionIds } → this worker triggers scans
 *   one at a time under the API's 6/min limit and writes progress to
 *   chrome.storage.local as "es_scan_<rev>_<id>" = { state, t, projection? },
 *   where projection is ScanDecision.read(payload): the served verdict,
 *   coverage and assessments, never a score.
 * A scan starts only when the user asks for one: signed-out users get few a day.
 * The popup renders those records live via chrome.storage.onChanged.
 */
'use strict';

importScripts('scan-decision.js');

var API = 'https://extensionshield.com';
var TRIGGER_GAP_MS = 10500;      // API allows 6 triggers/min; leave headroom
var BUSY_WAIT_MS = 61000;        // the site is busy or limits us: ask once more after this
var MAX_COOLDOWN_S = 300;        // wait this long for the next scan, not longer
var POLL_FIRST_MS = 4000;        // then less and less often, up to POLL_LONGEST_MS
var POLL_LONGEST_MS = 20000;
var POLL_MAX_ATTEMPTS = 40;      // ~13 minutes: a scan can wait for others on the server
var KEEPALIVE_STEP_MS = 5000;    // extension API calls reset the SW idle timer
var CACHE_PREFIX = 'es:' + ScanDecision.storageRevision + ':';   // written by the popup
var RECORD_PREFIX = 'es_scan_' + ScanDecision.storageRevision + '_';
var QUEUE_KEY = 'es:queue';       // still to scan, the current one first
var BATCH_KEY = 'es:batch';       // the same run with the finished ones, for "2 of 3"

/* ── Small utils ── */
function delay(ms) {
  return new Promise(function (resolve) { setTimeout(resolve, ms); });
}

/** Up to a quarter longer, so many browsers don't ask at the same moment. */
function spread(ms) { return ms * (1 + Math.random() / 4); }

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
var ANSWER_MS = 20000;           // a server that takes longer counts as down
var DOWN_AFTER = 5;              // unanswered questions in a row about a running scan
var OUT_OF_REACH = new Set(['offline', 'unavailable', 'busy']);

/** No answer in time, or an error page instead of data: the site is down. Anything else: no connection. */
function failureOf(e) {
  return e && (e.name === 'TimeoutError' || e.name === 'SyntaxError') ? 'unavailable' : 'offline';
}

async function fetchResults(extId) {
  try {
    var res = await fetch(API + '/api/scan/results/' + encodeURIComponent(extId), {
      signal: AbortSignal.timeout(ANSWER_MS),
      headers: { 'X-Prefer-Soft-NotFound': 'true' }
    });
    if (res.status === 404) return { _st: 'not_found' };
    if (res.status === 429) return { _st: 'busy' };
    if (res.status >= 500) return { _st: 'unavailable' };
    if (!res.ok) return { _st: 'error' };
    var j = await res.json();
    if (j && j._st === 'not_found') return { _st: 'not_found' };
    j._st = 'ok';
    return j;
  } catch (e) {
    return { _st: failureOf(e) };
  }
}

async function triggerScan(extId, flags) {
  try {
    var res = await fetch(API + '/api/scan/trigger', {
      method: 'POST',
      signal: AbortSignal.timeout(ANSWER_MS),
      headers: { 'Content-Type': 'application/json', 'X-ES-Client': 'extension' },
      body: JSON.stringify(Object.assign({ url: 'https://chromewebstore.google.com/detail/x/' + encodeURIComponent(extId) }, flags))
    });
    if (res.status === 429) return await readRefusal(res);
    if (res.status >= 500) return { status: 'unavailable' };
    if (res.status === 409) {
      var detail = (await res.json()).detail;
      return { status: 'refused', message: typeof detail === 'string' ? detail : null };
    }
    if (!res.ok) return { status: 'error' };
    return await res.json();
  } catch (e) {
    return { status: failureOf(e) };
  }
}

/**
 * A 429 is either the 6-a-minute limit, which passes soon, or a limit on new
 * scans (daily, or a wait between two), which the server explains in `detail`.
 */
async function readRefusal(res) {
  var detail = null;
  try { detail = (await res.json()).detail; } catch (e) { /* no body */ }
  if (!detail || !detail.error_code) return { status: 'rate_limited' };
  var message = typeof detail.message === 'string' ? detail.message : null;
  var until = Date.parse(detail.reset_at);
  var wait = false;
  if (detail.retry_after_seconds > 0) {
    until = Date.now() + detail.retry_after_seconds * 1000;
    // A short wait between two scans, unless today's scans are used up anyway.
    var limits = await readLimits();
    if (limits && limits.remaining === 0) {
      until = Date.parse(limits.reset_at) || until;
      message = null;
    } else {
      wait = detail.error_code === 'SCAN_COOLDOWN' && detail.retry_after_seconds <= MAX_COOLDOWN_S;
    }
  }
  return { status: 'limit', wait: wait, message: message, until: until || Date.now() + 3600 * 1000 };
}

/** Today's limit, or null when unknown. Asking costs nothing. */
async function readLimits() {
  try {
    var res = await fetch(API + '/api/limits/deep-scan', {
      cache: 'no-store', signal: AbortSignal.timeout(ANSWER_MS), headers: { 'X-ES-Client': 'extension' }
    });
    return res.ok ? await res.json() : null;
  } catch (e) { return null; }
}

function failed(payload) {
  return payload.status === 'failed' || payload.status === 'error';
}

async function waitForScan(extId, attemptId) {
  // With the attempt id the status survives a server restart.
  var query = attemptId ? '?attempt_id=' + encodeURIComponent(attemptId) : '';
  var wait = POLL_FIRST_MS;
  var missed = 0;
  for (var i = 0; i < POLL_MAX_ATTEMPTS; i++) {
    await delayAlive(spread(wait));
    wait = Math.min(wait * 1.5, POLL_LONGEST_MS);
    var problem = null;
    try {
      var res = await fetch(API + '/api/scan/status/' + encodeURIComponent(extId) + query, { signal: AbortSignal.timeout(ANSWER_MS) });
      // The server no longer follows this attempt. The report may be there anyway.
      if (attemptId && res.status === 404) return fetchResults(extId);
      if (res.ok) {
        var st = await res.json();
        if (st.status === 'completed' || st.scanned) return fetchResults(extId);
        if (st.status === 'error' || st.status === 'failed') return { _st: 'error' };
      } else if (res.status === 429 || res.status >= 500) {
        wait = BUSY_WAIT_MS;
        problem = res.status === 429 ? 'busy' : 'unavailable';
      }
    } catch (e) { problem = failureOf(e); }
    // A restart takes a minute or two. After that, say so instead of "Scanning…".
    missed = problem ? missed + 1 : 0;
    if (missed >= DOWN_AFTER) return { _st: problem };
  }
  return { _st: 'timeout' };
}

function asksForRescan(result) {
  var decision = ScanDecision.read(result).decision;
  return !!decision && decision.authority === 'rescan_required';
}

/** The server asks for a new scan itself, or its result is for an older version than the one installed here. */
async function needsRescan(extId, result) {
  if (asksForRescan(result)) return true;
  var ext = (await getAllExtensions()).find(function (e) { return e.id === extId; });
  return !!ext && ScanDecision.isOutdated(ScanDecision.read(result).scannedVersion, ext.version);
}

function inMinutes(ms) {
  var minutes = Math.max(1, Math.ceil(ms / 60000));
  return minutes === 1 ? 'about a minute' : 'about ' + minutes + ' minutes';
}

/* ── Scan one extension end-to-end, writing progress records ── */
async function scanExtension(extId) {
  await setRecord(extId, { state: 'scanning' });

  var result = await fetchResults(extId);
  var note = null;

  if (result._st === 'not_found' || (result._st === 'ok' && (failed(result) || await needsRescan(extId, result)))) {
    var trigger = await triggerScan(extId);

    if (trigger.status === 'rate_limited' || trigger.status === 'unavailable') {
      await setRecord(extId, { state: 'queued', message: 'We’re ' + (trigger.status === 'unavailable' ? 'down' : 'busy') + ' right now. We’ll try again in about a minute.' });
      await delayAlive(spread(BUSY_WAIT_MS));
      await setRecord(extId, { state: 'scanning' });
      trigger = await triggerScan(extId);
    }

    if (trigger.status === 'limit' && trigger.wait) {
      await setRecord(extId, { state: 'queued', message: 'Next scan in ' + inMinutes(trigger.until - Date.now()) + '. You can close this window.' });
      await delayAlive(Math.max(0, trigger.until - Date.now()) + 1000);
      await setRecord(extId, { state: 'scanning' });
      trigger = await triggerScan(extId);
    }

    if (trigger.status === 'limit') {
      var limit = { state: 'limit', message: trigger.message, until: trigger.until };
      await setRecord(extId, limit);
      return { extensionId: extId, scanned: false, error: 'limit', stop: limit };
    }

    if (trigger.status === 'rate_limited' || trigger.status === 'unavailable' ||
        trigger.status === 'offline' || trigger.status === 'error' || trigger.status === 'refused') {
      var states = { rate_limited: 'busy', refused: 'error' };
      var stopped = { state: states[trigger.status] || trigger.status, message: (trigger.status === 'refused' && trigger.message) || null };
      await setRecord(extId, stopped);
      // Asking a busy or unreachable site for the next one makes it worse.
      var stop = OUT_OF_REACH.has(stopped.state) ? stopped : null;
      return { extensionId: extId, scanned: false, error: trigger.status, stop: stop };
    }

    if (trigger.status === 'completed' || trigger.already_scanned) {
      result = await fetchResults(extId);
      if (result._st === 'ok' && !failed(result) && asksForRescan(result)) {
        // The server kept its old report. Only this kind of request says why (409).
        var again = await triggerScan(extId, { refresh_coverage: true });
        if (again.status === 'refused') note = again.message;
        // Or it did start a scan, so that one is followed.
        else if (again.attempt_id) result = await waitForScan(extId, again.attempt_id);
      }
    } else {
      result = await waitForScan(extId, trigger.attempt_id);
    }
  }

  if (result._st === 'ok' && failed(result)) result = { _st: 'failed' };

  if (result._st === 'ok') {
    // Store only the decision projection; full reports stay on the website.
    await setRecord(extId, {
      state: 'ok',
      name: extractName(result),
      projection: ScanDecision.read(result),
      note: note
    });
    return { extensionId: extId, scanned: true };
  }

  var state = result._st || 'error';
  await setRecord(extId, { state: state });
  return { extensionId: extId, scanned: false, error: state, stop: OUT_OF_REACH.has(state) ? { state: state } : null };
}

/* ── Queue ── */
var queue = [];
var batch = [];
var queueRunning = false;

async function persistQueue() {
  var o = {}; o[QUEUE_KEY] = queue.slice(); o[BATCH_KEY] = batch.slice();
  await chrome.storage.local.set(o);
}

async function restoreQueue() {
  var r = await chrome.storage.local.get([QUEUE_KEY, BATCH_KEY]);
  var saved = r[QUEUE_KEY];
  if (Array.isArray(r[BATCH_KEY])) batch = r[BATCH_KEY];
  if (Array.isArray(saved) && saved.length) {
    saved.forEach(function (id) { if (queue.indexOf(id) === -1) queue.push(id); });
  }
}

async function enqueue(ids) {
  await restored;
  if (!queue.length) batch = [];
  var added = 0;
  for (var i = 0; i < ids.length; i++) {
    var id = ids[i];
    if (typeof id !== 'string' || !/^[a-p]{32}$/.test(id)) continue;
    if (queue.indexOf(id) !== -1) continue;
    queue.push(id);
    if (batch.indexOf(id) === -1) batch.push(id);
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
      var outcome = null;
      try {
        outcome = await scanExtension(id);
      } catch (e) {
        await setRecord(id, { state: 'error' });
      }
      queue.shift();
      if (outcome && outcome.stop) {
        // The rest would be refused too. Say so once instead of trying each.
        while (queue.length) await setRecord(queue.shift(), outcome.stop);
      }
      await persistQueue();
      await updateBadge();
      if (queue.length) await delayAlive(TRIGGER_GAP_MS);
    }
  } finally {
    queueRunning = false;
  }
}

/* ── Action badge: extensions that are on and Blocked at the installed version ── */
async function updateBadge() {
  try {
    var exts = (await getAllExtensions()).filter(function (e) { return e.enabled; });
    var keys = [];
    exts.forEach(function (e) { keys.push(recordKey(e.id), CACHE_PREFIX + e.id + ':' + e.version); });
    var saved = keys.length ? await chrome.storage.local.get(keys) : {};
    var blocked = exts.filter(function (e) {
      // The newer of the popup's lookup and this worker's own scan.
      var record = saved[recordKey(e.id)];
      var lookup = saved[CACHE_PREFIX + e.id + ':' + e.version];
      var scanned = record && record.state === 'ok' ? record.projection : null;
      var p = lookup && (!scanned || lookup.t >= record.t) ? lookup.d : scanned;
      return p && p.decision && p.decision.verdict === 'BLOCK' && p.scannedVersion === e.version;
    }).length;
    await chrome.action.setBadgeBackgroundColor({ color: '#b91c1c' });
    await chrome.action.setBadgeText({ text: blocked ? String(blocked) : '' });
  } catch (e) { /* badge is best-effort */ }
}

/* ── Messages ── */
chrome.runtime.onMessage.addListener(function (msg, sender, sendResponse) {
  (async function () {
    switch (msg && msg.action) {
      case 'queueScans':
        return { queued: await enqueue(Array.isArray(msg.extensionIds) ? msg.extensionIds : []) };
      case 'refreshBadge':
        await updateBadge();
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

  chrome.management.onInstalled.addListener(updateBadge);
  chrome.management.onEnabled.addListener(updateBadge);
  chrome.management.onDisabled.addListener(updateBadge);
  chrome.management.onUninstalled.addListener(function (extId) {
    chrome.storage.local.remove(recordKey(extId));
    updateBadge();
  });
}

// Chrome wakes a stopped worker only for listeners added right away, not after
// a wait. Without the permission chrome.management is missing and this is a no-op.
registerManagementListeners();

if (chrome.permissions && chrome.permissions.onAdded) {
  chrome.permissions.onAdded.addListener(function (p) {
    if (!p || !p.permissions || p.permissions.indexOf('management') === -1) return;
    registerManagementListeners();
    // Chrome's question closes the popup, so open it again on the list.
    // Chrome before 127 refuses this. Then it opens with the next click, as before.
    if (chrome.action.openPopup) chrome.action.openPopup().catch(function () {});
  });
}

/* ── Resume any queued work after the worker restarts ── */
var restored = restoreQueue();
restored.then(function () { if (queue.length) processQueue(); });
// Listening is what makes Chrome start this worker again with the browser.
if (chrome.runtime.onStartup) chrome.runtime.onStartup.addListener(function () {});

chrome.runtime.onInstalled.addListener(function (details) {
  if (!details) return;
  if (details.reason === 'install') chrome.action.setBadgeText({ text: '' });
  if (details.reason === 'update') removeOldData();
});

/* What earlier versions saved and this one never reads. */
async function removeOldData() {
  var all = await chrome.storage.local.get(null);
  var old = Object.keys(all).filter(function (key) {
    return key === 'es:theme' || key === 'es:view' || key.indexOf('es:reviewed:') === 0 ||
      /^es:[a-p]{32}:/.test(key) ||
      (/^es:\d+:/.test(key) && key.indexOf(CACHE_PREFIX) !== 0) ||
      (/^es_scan_/.test(key) && key.indexOf(RECORD_PREFIX) !== 0);
  });
  if (old.length) await chrome.storage.local.remove(old);
}
