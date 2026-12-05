/* ExtensionShield service worker — manages extension scanning in background */
'use strict';

importScripts('scan-decision.js');

var API = 'https://extensionshield.com';
var BATCH_DELAY_MS = 10000; // 6 triggers/min max; stay under the API limit

function delay(ms) {
  return new Promise(function (resolve) { setTimeout(resolve, ms); });
}

async function getAllExtensions() {
  var all = await chrome.management.getAll();
  var selfId = chrome.runtime.id;
  return all.filter(function (e) {
    if (!e.permissions) e.permissions = [];
    return e.type === 'extension' && e.id !== selfId;
  });
}

async function fetchResults(extId) {
  try {
    var res = await fetch(API + '/api/scan/results/' + encodeURIComponent(extId));
    if (res.status === 404) return { _st: 'not_found' };
    if (!res.ok) return { _st: 'error' };
    var j = await res.json();
    j._st = 'ok';
    return j;
  } catch (e) {
    return { _st: 'error' };
  }
}

async function triggerScan(extId) {
  try {
    var webstoreUrl = 'https://chromewebstore.google.com/detail/x/' + encodeURIComponent(extId);
    var res = await fetch(API + '/api/scan/trigger', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: webstoreUrl })
    });
    if (!res.ok) return { status: 'error' };
    return await res.json();
  } catch (e) {
    return { status: 'error' };
  }
}

async function waitForScan(extId, maxAttempts) {
  maxAttempts = maxAttempts || 60;
  for (var i = 0; i < maxAttempts; i++) {
    await delay(3000);
    try {
      var res = await fetch(API + '/api/scan/status/' + encodeURIComponent(extId));
      if (res.ok) {
        var st = await res.json();
        if (st.status === 'completed' || st.scanned) {
          return fetchResults(extId);
        }
        if (st.status === 'error' || st.status === 'failed') {
          return { _st: 'error' };
        }
      }
    } catch (e) { /* retry */ }
  }
  return { _st: 'timeout' };
}

async function scanExtension(extId) {
  var result = await fetchResults(extId);

  if (result._st === 'not_found') {
    var trigger = await triggerScan(extId);
    if (trigger.status === 'completed' || trigger.already_scanned) {
      result = await fetchResults(extId);
    } else if (trigger.status !== 'error') {
      result = await waitForScan(extId);
    }
  }

  if (result._st === 'ok') {
    var stored = {
      extensionId: extId,
      name: result.extension_name || result.metadata && (result.metadata.title || result.metadata.name) || result.manifest && result.manifest.name || extId,
      ...ScanDecision.read(result),
      slug: result.slug || result.extension_slug,
      scanned: true,
      scanDate: result.timestamp || result.scanned_at || null
    };
    var obj = {};
    obj['es_scan_' + ScanDecision.storageRevision + '_' + extId] = stored;
    await chrome.storage.local.set(obj);
    return stored;
  }

  return { extensionId: extId, scanned: false, error: result._st };
}

async function batchScan(extensionIds, delayMs) {
  delayMs = delayMs || BATCH_DELAY_MS;
  var results = [];
  for (var i = 0; i < extensionIds.length; i++) {
    if (i > 0) await delay(delayMs);
    var r = await scanExtension(extensionIds[i]);
    results.push(r);
    chrome.runtime.sendMessage({
      type: 'BATCH_SCAN_PROGRESS',
      current: i + 1,
      total: extensionIds.length,
      extensionId: extensionIds[i]
    }).catch(function () {});
  }
  chrome.runtime.sendMessage({
    type: 'BATCH_SCAN_COMPLETE',
    results: results
  }).catch(function () {});
  return results;
}

chrome.runtime.onMessage.addListener(function (msg, sender, sendResponse) {
  (async function () {
    switch (msg.action) {
      case 'getAllExtensions':
        return await getAllExtensions();
      case 'scanExtension':
        return await scanExtension(msg.extensionId);
      case 'batchScanExtensions':
        return await batchScan(msg.extensionIds, msg.delay);
      case 'getScanResult':
        var data = await chrome.storage.local.get('es_scan_' + ScanDecision.storageRevision + '_' + msg.extensionId);
        var scan = data['es_scan_' + ScanDecision.storageRevision + '_' + msg.extensionId];
        if (!ScanDecision.hasDecisionProjection(scan)) return null;
        return {
          ...scan,
          versionCaveat: ScanDecision.versionCaveat(scan.scannedVersion, msg.installedVersion)
        };
      default:
        return { error: 'Unknown action' };
    }
  })().then(sendResponse);
  return true;
});

chrome.management.onInstalled.addListener(function (ext) {
  if (ext.id !== chrome.runtime.id && ext.type === 'extension') {
    setTimeout(function () {
      scanExtension(ext.id);
    }, 3000);
  }
});

chrome.management.onUninstalled.addListener(function (extId) {
  chrome.storage.local.remove('es_scan_' + ScanDecision.storageRevision + '_' + extId);
});

console.log('[ExtensionShield] Background service worker initialized');
