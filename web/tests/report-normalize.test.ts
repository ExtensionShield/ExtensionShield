/** The listing facts and disclosures the report reads from a scan detail response. */
import { describe, it, expect } from 'vitest';
import { normalizeScanResult, normalizeScanResultSafe, toRelativeEvidencePath } from '../src/report/model/normalizeScanResult';
import type { RawScanResult } from '../src/report/model/reportTypes';

describe('normalizeScanResult', () => {
  it('reads the meta facts, and names an extension without a name', () => {
    expect(normalizeScanResult({ extension_id: 'test123' }).meta).toMatchObject({ extensionId: 'test123', name: 'Unknown Extension' });
    const { meta } = normalizeScanResult({
      extension_id: 'aaaabbbbccccddddeeeeffffgggghhhh',
      extension_name: 'Example Slot Checker',
      metadata: { title: 'Example Slot Checker', user_count: 70000, rating: 4.6, ratings_count: 1000 },
      manifest: { name: 'Example Slot Checker', version: '4.6.6', permissions: ['storage'] },
    });
    expect(meta).toMatchObject({ name: 'Example Slot Checker', version: '4.6.6', users: 70000, rating: 4.6, ratingCount: 1000 });
  });

  it('throws without an extension id, and the safe variant returns null', () => {
    expect(() => normalizeScanResult({} as RawScanResult)).toThrow();
    for (const raw of [null, undefined, {} as RawScanResult]) expect(normalizeScanResultSafe(raw)).toBeNull();
  });

  it('should normalize publisher_disclosures with NON_TRADER and links', () => {
    const rawWithDisclosures: RawScanResult = {
      extension_id: 'ext-with-disclosures',
      publisher_disclosures: {
        trader_status: 'NON_TRADER',
        developer_website_url: 'https://example.com',
        support_email: 'support@example.com',
        privacy_policy_url: 'https://example.com/privacy',
        user_count: 50000,
        rating_value: 4.5,
        rating_count: 1200,
        last_updated_iso: 'March 2025',
      },
    };
    const result = normalizeScanResult(rawWithDisclosures);
    expect(result.publisherDisclosures).toBeDefined();
    expect(result.publisherDisclosures!.trader_status).toBe('NON_TRADER');
    expect(result.publisherDisclosures!.developer_website_url).toBe('https://example.com');
    expect(result.publisherDisclosures!.support_email).toBe('support@example.com');
    expect(result.publisherDisclosures!.privacy_policy_url).toBe('https://example.com/privacy');
    expect(result.publisherDisclosures!.user_count).toBe(50000);
    expect(result.publisherDisclosures!.rating_value).toBe(4.5);
    expect(result.publisherDisclosures!.rating_count).toBe(1200);
    expect(result.publisherDisclosures!.last_updated_iso).toBe('March 2025');
  });

  it('should map missing trader_status to UNKNOWN and null links to null', () => {
    const rawMinimalDisclosures: RawScanResult = {
      extension_id: 'ext-minimal',
      publisher_disclosures: {
        trader_status: 'UNKNOWN',
        developer_website_url: null,
        support_email: null,
        privacy_policy_url: null,
      },
    };
    const result = normalizeScanResult(rawMinimalDisclosures);
    expect(result.publisherDisclosures).toBeDefined();
    expect(result.publisherDisclosures!.trader_status).toBe('UNKNOWN');
    expect(result.publisherDisclosures!.developer_website_url).toBeNull();
    expect(result.publisherDisclosures!.support_email).toBeNull();
    expect(result.publisherDisclosures!.privacy_policy_url).toBeNull();
  });
});

const ABS_PATH = '/home/user/Developer/ExtensionShield/extensions_storage/extracted_ghbmnn.crx_85418/service_worker_bin_prod.js';
const LEAK_FRAGMENTS = ['/Users/', '/home/', 'extensions_storage', 'extracted_', 'C:/'];

describe('toRelativeEvidencePath', () => {
  it('strips the local prefix down to the archive-relative path', () => {
    expect(toRelativeEvidencePath(ABS_PATH)).toBe('service_worker_bin_prod.js');
    expect(toRelativeEvidencePath('/Users/x/ExtensionShield/extensions_storage/extracted_xxx/js/background.js'))
      .toBe('js/background.js');
    expect(toRelativeEvidencePath('/home/ci/extensions_storage/extracted_y/js/background-combo.js'))
      .toBe('js/background-combo.js');
  });

  it('keeps already-relative paths unchanged', () => {
    expect(toRelativeEvidencePath('js/jsonpath.js')).toBe('js/jsonpath.js');
    expect(toRelativeEvidencePath('service_worker_bin_prod.js')).toBe('service_worker_bin_prod.js');
  });

  it('falls back to the basename for any other absolute/local path (no leak)', () => {
    expect(toRelativeEvidencePath('/home/user/secret/app.js')).toBe('app.js');
    expect(toRelativeEvidencePath('C:/Users/dev/ext/background.js')).toBe('background.js');
  });

  it('never emits a local machine/user path fragment', () => {
    for (const p of [ABS_PATH, '/home/ci/extensions_storage/extracted_a/js/x.js', 'C:/Users/d/y.js']) {
      const out = toRelativeEvidencePath(p);
      for (const frag of LEAK_FRAGMENTS) expect(out.includes(frag)).toBe(false);
    }
  });
});
