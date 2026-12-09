import { describe, expect, it } from 'vitest';
import { REPORT_QUICK_NAV_ITEMS } from './ScanResultsPageV2.constants';

describe('ScanResultsPageV2 report flow', () => {
  it('links quick navigation to Evidence & Technical Details instead of the removed Analyzer Coverage section', () => {
    expect(REPORT_QUICK_NAV_ITEMS).not.toContainEqual(expect.objectContaining({ id: 'analyzer-coverage' }));
    expect(REPORT_QUICK_NAV_ITEMS).toContainEqual({
      id: 'evidence-technical-details',
      label: 'Evidence & Technical Details / Coverage',
    });
  });
});
