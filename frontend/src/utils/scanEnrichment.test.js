import { afterEach, describe, expect, it, vi } from 'vitest';
import databaseService from '../services/databaseService';
import { countReportFindings, enrichScan } from './scanEnrichment';

const makeRawScan = () => ({
  extension_id: 'eimadpbcbfnmbkopoojfekhnkhdbieeh',
  extension_name: 'Dark Reader',
  total_findings: 30,
  security_score: 71,
  risk_level: 'MEDIUM',
  metadata: {
    title: 'Dark Reader',
    user_count: 6000000,
    rating: 4.7,
  },
  manifest: {
    permissions: [],
    host_permissions: [],
  },
  scoring_v2: { decision: 'NEEDS_REVIEW' },
  decision_table: {
    verdict: 'NEEDS_REVIEW',
    assessments: [
      { dimension: 'security', level: 'concern', coverage: 'complete', deciding: ['a#1'], missing: [] },
      { dimension: 'privacy', level: 'concern', coverage: 'complete', deciding: [], missing: [] },
      { dimension: 'governance', level: 'concern', coverage: 'complete', deciding: [], missing: [] },
    ],
    findings: [
      { id: 'a#1', claim: 'network_send', dimension: 'security', level: 'concern' },
      { id: 'a#2', claim: 'key_capture', dimension: 'security', level: 'concern' },
      { id: 'a#3', claim: 'secret_read', dimension: 'security', level: 'concern' },
      { id: 'a#4', claim: 'malicious_behavior_pattern', dimension: 'security', level: 'concern' },
      { id: 'a#5', claim: 'undisclosed_data_exposure', dimension: 'privacy', level: 'concern' },
      { id: 'a#6', claim: 'sensitive_common_capability', dimension: 'privacy', level: 'concern' },
      { id: 'a#7', claim: 'restricted_permission', dimension: 'governance', level: 'concern' },
      { id: 'a#8', claim: 'disclosure_review', dimension: 'governance', level: 'concern' },
      // A note is context, not a finding to count.
      { id: 'a#9', claim: 'network_permission', dimension: 'governance', level: 'note' },
    ],
  },
});

describe('scanEnrichment report finding count', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('counts normalized report findings instead of raw backend total_findings', () => {
    expect(countReportFindings(makeRawScan())).toBe(8);
  });

  it('uses normalized report count when enriching recent scans', async () => {
    const enriched = await enrichScan(makeRawScan(), { skipFullFetch: true });
    expect(enriched.findings_count).toBe(8);
  });

  it('preserves an unavailable score and the review risk in recent scans', async () => {
    const row = {
      ...makeRawScan(),
      scoring_v2: { overall_score: null },
      risk_and_signals: { risk: null, signals: {} },
      risk_level: 'medium',
    };
    const enriched = await enrichScan(row, { skipFullFetch: true });
    expect(enriched.score).toBeNull();
    expect(enriched.risk_level).toBe('MEDIUM');
  });

  it('uses the full report count when recent row data is stale', async () => {
    const recentRow = makeRawScan();
    recentRow.decision_table.findings.push({
      id: 'a#10', claim: 'stale_recent_only_finding', dimension: 'security', level: 'concern',
    });

    vi.spyOn(databaseService, 'getScanResult').mockResolvedValue(makeRawScan());

    const enriched = await enrichScan(recentRow, { skipFullFetch: false });
    expect(enriched.findings_count).toBe(8);
  });
});
