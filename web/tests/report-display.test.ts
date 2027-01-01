import { describe, it, expect } from 'vitest';
import { normalizeVerdictKey, resolveScanAvailability, resolveStoreStatus, resolveVerdictDisplay } from '../src/report/model/reportDisplay';

describe('resolveVerdictDisplay — verdict is the single source of truth', () => {
  it('ALLOW is calm and evidence-backed', () => {
    const v = resolveVerdictDisplay('ALLOW');
    expect(v.key).toBe('ALLOW');
    expect(v.label).toBe('ALLOW');
    expect(v.tone).toBe('good');
    expect(v.headline).toMatch(/limited to the checks performed/i);
    expect(v.body).toMatch(/Network behavior and threat-intelligence reputation were not assessed/);
  });

  it('NEEDS_REVIEW (and WARN alias) never says "Safe"', () => {
    for (const d of ['NEEDS_REVIEW', 'WARN', 'REVIEW']) {
      const v = resolveVerdictDisplay(d);
      expect(v.key).toBe('NEEDS_REVIEW');
      expect(v.label).toBe('NEEDS REVIEW');
      expect(v.tone).toBe('warn');
      expect(v.headline).toMatch(/Review recommended before installing/i);
      expect(`${v.label} ${v.headline} ${v.body}`).not.toMatch(/\bsafe\b/i);
    }
  });

  it('BLOCK never says "Safe" and recommends blocking', () => {
    const v = resolveVerdictDisplay('BLOCK');
    expect(v.key).toBe('BLOCK');
    expect(v.label).toBe('BLOCK');
    expect(v.tone).toBe('bad');
    expect(v.headline).toMatch(/Block recommended/i);
    expect(`${v.label} ${v.headline} ${v.body}`).not.toMatch(/\bsafe\b/i);
  });

  it('unknown/missing verdict stays unavailable', () => {
    expect(resolveVerdictDisplay(null).key).toBeNull();
    expect(resolveVerdictDisplay(undefined).headline).toBe('Decision unavailable.');
    expect(normalizeVerdictKey('nonsense')).toBeNull();
  });
});

// A definitively unavailable extension: acquisition failed and NOTHING real was
// captured (no signal_pack, all-null store metadata, empty manifest). Mirrors the
// served payload for a "This item is not available" extension whose download
// returned no file.
const UNAVAILABLE_PAYLOAD = {
  status: 'failed',
  error: 'Extension download returned no file.',
  url: 'https://chromewebstore.google.com/detail/pgpidfocdapogajplhjofamgeboonmmj',
  metadata: {
    title: null, user_count: null, rating: null, version: null, last_updated: null,
  },
  manifest: {},
};

// A legitimate partial: the package download failed, but the store listing WAS
// captured — real evidence exists, so the report stays available (qualified).
const PARTIAL_LISTING_PAYLOAD = {
  status: 'failed',
  error: 'Extension download returned no file.',
  url: 'https://chromewebstore.google.com/detail/abc',
  metadata: { user_count: 5000, rating: 4.2, version: '1.2.3' },
  manifest: {},
};

// A valid full scan: analyzers ran, listing + manifest present.
const FULL_SCAN_PAYLOAD = {
  status: 'completed',
  metadata: { user_count: 20000, rating: 4.9, version: '2.0.0' },
  manifest: { name: 'X', version: '2.0.0', manifest_version: 3, permissions: ['storage'] },
  governance_bundle: {
    signal_pack: {
      sast: { files_scanned: 3 },
      network: { enabled: true },
    },
  },
};

describe('resolveScanAvailability — unavailable vs partial vs full', () => {
  it('marks a failed no-evidence extension UNAVAILABLE with the download reason', () => {
    const a = resolveScanAvailability(UNAVAILABLE_PAYLOAD);
    expect(a.unavailable).toBe(true);
    expect(a.available).toBe(false);
    expect(a.reason).toBe('Extension download returned no file.');
  });

  it('keeps a failed scan AVAILABLE when real evidence (store listing) exists', () => {
    const a = resolveScanAvailability(PARTIAL_LISTING_PAYLOAD);
    expect(a.unavailable).toBe(false);
    expect(a.available).toBe(true);
    expect(a.reason).toBeNull();
  });

  it('keeps a valid full scan AVAILABLE', () => {
    const a = resolveScanAvailability(FULL_SCAN_PAYLOAD);
    expect(a.unavailable).toBe(false);
    expect(a.available).toBe(true);
  });

  it('a valid historical (completed) scan is AVAILABLE even with no analyzer coverage', () => {
    // A failed CURRENT scan must not overwrite a good historical one (backend
    // guard); when the served payload IS the good historical scan (status
    // completed), it renders normally rather than as "unavailable".
    const historical = { status: 'completed', metadata: { version: '1.0.0' }, manifest: {} };
    expect(resolveScanAvailability(historical).unavailable).toBe(false);
  });

  it('falls back to a generic reason when a failed payload carries no error text', () => {
    const a = resolveScanAvailability({ status: 'failed', metadata: {}, manifest: {} });
    expect(a.unavailable).toBe(true);
    expect(a.reason).toMatch(/could not be retrieved/i);
  });

  it('never marks a null/garbage payload unavailable', () => {
    expect(resolveScanAvailability(null).unavailable).toBe(false);
    expect(resolveScanAvailability(undefined).available).toBe(true);
  });
});

describe('resolveStoreStatus — Chrome Web Store liveness (Part 4)', () => {
  it('reports unavailable when the store_status metadata says unavailable', () => {
    const raw = { status: 'completed', store_status: { status: 'unavailable', reason: 'Chrome Web Store item unavailable' } };
    const s = resolveStoreStatus(raw);
    expect(s.unavailable).toBe(true);
    expect(s.status).toBe('unavailable');
    expect(s.reason).toMatch(/unavailable/i);
  });

  it('does NOT gate on available / unknown / missing store_status', () => {
    expect(resolveStoreStatus({ store_status: { status: 'available' } }).unavailable).toBe(false);
    expect(resolveStoreStatus({ store_status: { status: 'unknown' } }).unavailable).toBe(false);
    expect(resolveStoreStatus({ status: 'completed' }).unavailable).toBe(false); // no field
    expect(resolveStoreStatus({}).status).toBe('unknown');
  });

  it('is defensive against null/garbage payloads', () => {
    expect(resolveStoreStatus(null).unavailable).toBe(false);
    expect(resolveStoreStatus(undefined).status).toBe('unknown');
    expect(resolveStoreStatus({ store_status: 'nope' }).unavailable).toBe(false);
  });
});
