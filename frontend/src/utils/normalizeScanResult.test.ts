/**
 * normalizeScanResult Tests & Runtime Assertions
 *
 * This module provides:
 * 1. Jest-compatible test suites (when Jest/Vitest is configured)
 * 2. Runtime assertions that can be called directly
 * 3. Test fixtures for manual validation
 *
 * To run runtime assertions in browser console:
 *   window.__runNormalizerAssertions()
 */

import {
  normalizeScanResult,
  normalizeScanResultSafe,
  createEmptyReportViewModel,
  coherentRiskLevel,
  extractFindingsByLayer,
  toRelativeEvidencePath,
} from './normalizeScanResult';
import coverageReports from './__fixtures__/coverageReports.json';
import type { RawScanResult, ReportViewModel } from './reportTypes';

// Polyfill for environments without Jest
const describe = typeof global !== 'undefined' && (global as Record<string, unknown>).describe
  ? (global as Record<string, unknown>).describe as (name: string, fn: () => void) => void
  : (name: string, fn: () => void) => { /* no-op in non-test environments */ };
const it = typeof global !== 'undefined' && (global as Record<string, unknown>).it
  ? (global as Record<string, unknown>).it as (name: string, fn: () => void) => void
  : (name: string, fn: () => void) => { /* no-op in non-test environments */ };
const expect = typeof global !== 'undefined' && (global as Record<string, unknown>).expect
  ? (global as Record<string, unknown>).expect as (value: unknown) => {
      toBe: (expected: unknown) => void;
      toBeNull: () => void;
      toBeDefined: () => void;
      toEqual: (expected: unknown) => void;
      toContain: (expected: unknown) => void;
      toBeGreaterThan: (expected: number) => void;
      toThrow: () => void;
    }
  : (value: unknown) => ({
      toBe: () => {},
      toBeNull: () => {},
      toBeDefined: () => {},
      toEqual: () => {},
      toContain: () => {},
      toBeGreaterThan: () => {},
      toThrow: () => {},
    });

// =============================================================================
// TEST FIXTURES
// =============================================================================

/**
 * Minimal valid raw result (only required field)
 */
const minimalRawResult: RawScanResult = {
  extension_id: 'test123',
};

describe('incomplete replay', () => {
  it('keeps the decision and ignores stale score and confidence aliases', () => {
    const report = normalizeScanResult({
      ...minimalRawResult,
      overall_security_score: 98,
      overall_confidence: 0.9,
      scoring_v2: { overall_score: null },
      governance_bundle: {
        decision: { final_verdict: 'NEEDS_REVIEW', replay_status: 'incomplete' },
      },
    });
    expect(report.scores.overall.score).toBeNull();
    expect(report.scores.overall.confidence).toBeNull();
    expect(report.scores.security.score).toBeNull();
    expect(report.scores.decision).toBe('WARN');
  });
});

/**
 * Complete raw result with scoring_v2
 */
const completeRawResult: RawScanResult = {
  extension_id: 'beepaenfejnphdgnkmccjcfiieihhogl',
  extension_name: 'Check US Visa Slots - USVisaScheduling',
  url: 'https://chromewebstore.google.com/detail/check-us-visa-slots-usvis/beepaenfejnphdgnkmccjcfiieihhogl',
  timestamp: '2026-02-02T18:03:14.904402',
  status: 'completed',
  metadata: {
    title: 'Check US Visa Slots - USVisaScheduling',
    user_count: 70000,
    rating: 4.6,
    ratings_count: 1000,
    last_updated: 'December 24, 2025',
    version: '4.6.6',
  },
  manifest: {
    name: 'Check US Visa Slots - USVisaScheduling',
    version: '4.6.6',
    manifest_version: 3,
    permissions: ['storage', 'activeTab', 'scripting'],
    host_permissions: ['https://*.usvisascheduling.com/*'],
  },
  scoring_v2: {
    scoring_version: 'v2',
    security_score: 75,
    privacy_score: 70,
    governance_score: 80,
    overall_score: 74,
    overall_confidence: 0.85,
    decision: 'ALLOW',
    decision_reasons: ['Overall score 74/100 - extension passes all checks'],
    hard_gates_triggered: [],
    risk_level: 'medium',
    security_layer: {
      layer_name: 'security',
      score: 75,
      risk: 0.25,
      risk_level: 'low',
      confidence: 0.9,
      factors: [
        {
          name: 'SAST',
          severity: 0.2,
          confidence: 0.9,
          weight: 0.4,
          contribution: 0.072,
          evidence_ids: ['ev_001'],
        },
        {
          name: 'VirusTotal',
          severity: 0.0,
          confidence: 1.0,
          weight: 0.3,
          contribution: 0,
          evidence_ids: [],
        },
      ],
    },
    privacy_layer: {
      layer_name: 'privacy',
      score: 70,
      risk: 0.3,
      confidence: 0.8,
      factors: [
        {
          name: 'Permissions',
          severity: 0.35,
          confidence: 0.7,
          weight: 0.5,
          contribution: 0.1225,
          evidence_ids: ['ev_002'],
        },
      ],
    },
    governance_layer: {
      layer_name: 'governance',
      score: 80,
      risk: 0.2,
      confidence: 0.75,
      factors: [],
    },
  },
  governance_bundle: {
    evidence_index: {
      evidence: {
        ev_001: {
          evidence_id: 'ev_001',
          file_path: 'js/content.js',
          line_start: 1,
          line_end: 1,
          snippet: 'function e(e){...',
          provenance: 'SAST: banking.third_party.external_api_calls [ERROR]',
          created_at: '2026-02-03T00:03:14.883037',
        },
        ev_002: {
          evidence_id: 'ev_002',
          file_path: 'manifest.json',
          snippet: '"permissions": ["scripting"]',
          provenance: 'Permission: scripting',
          created_at: '2026-02-03T00:03:14.883443',
        },
      },
    },
  },
  permissions_analysis: {
    permissions_details: {
      scripting: {
        permission_name: 'scripting',
        is_reasonable: false,
        justification_reasoning: 'High risk permission',
      },
      storage: {
        permission_name: 'storage',
        is_reasonable: true,
        justification_reasoning: 'Standard permission',
      },
    },
  },
};

/**
 * Legacy raw result (no scoring_v2)
 */
const legacyRawResult: RawScanResult = {
  extension_id: 'legacy123',
  extension_name: 'Legacy Extension',
  overall_security_score: 65,
  total_findings: 2,
  risk_distribution: { high: 0, medium: 2, low: 0 },
  overall_risk: 'medium',
  manifest: {
    permissions: ['storage', 'tabs'],
  },
  summary: {
    key_findings: [
      'Found external API calls',
      'Unreasonable permissions detected',
    ],
  },
};

/**
 * Raw result with hard gates triggered
 */
const blockedRawResult: RawScanResult = {
  extension_id: 'blocked123',
  extension_name: 'Blocked Extension',
  scoring_v2: {
    security_score: 15,
    privacy_score: 20,
    governance_score: 40,
    overall_score: 21,
    overall_confidence: 0.95,
    decision: 'BLOCK',
    decision_reasons: ['Dangerous code pattern found'],
    reasons: ['Dangerous code pattern found'],
    hard_gates_triggered: ['CRITICAL_SAST'],
    risk_level: 'critical',
  },
};

// =============================================================================
// TESTS
// =============================================================================

describe('normalizeScanResult', () => {
  describe('basic functionality', () => {
    it('should normalize a minimal raw result', () => {
      const result = normalizeScanResult(minimalRawResult);
      expect(result.meta.extensionId).toBe('test123');
      expect(result.meta.name).toBe('Unknown Extension');
      expect(result.scores.decision).toBeNull();
    });

    it('should normalize a complete raw result that still carries scoring_v2', () => {
      const result = normalizeScanResult(completeRawResult);

      // Meta
      expect(result.meta.extensionId).toBe('beepaenfejnphdgnkmccjcfiieihhogl');
      expect(result.meta.name).toBe('Check US Visa Slots - USVisaScheduling');
      expect(result.meta.version).toBe('4.6.6');
      expect(result.meta.users).toBe(70000);
      expect(result.meta.rating).toBe(4.6);

      // No score is shown, even though this payload still carries one (7.7).
      expect(result.scores.security.score).toBeNull();
      expect(result.scores.overall.score).toBeNull();
      expect(result.scores.overall.confidence).toBeNull();
      expect(result.scores.decision).toBe('ALLOW');
      expect(result.scores.overall.band).toBe('GOOD');
      // The engine's factors are not shown either.
      expect(result.factorsByLayer).toEqual({ security: [], privacy: [], governance: [] });

      // Evidence
      expect(Object.keys(result.evidenceIndex).length).toBe(2);
      expect(result.evidenceIndex['ev_001']).toBeDefined();
      expect(result.evidenceIndex['ev_001'].filePath).toBe('js/content.js');

      // Permissions
      expect(result.permissions.apiPermissions).toContain('storage');
      expect(result.permissions.unreasonablePermissions).toContain('scripting');
    });

    // -------------------------------------------------------------------------
    // Audit Fix #3: the overall (headline) band must reflect the authoritative
    // verdict, never just the score. A high-scoring BLOCK/NEEDS_REVIEW must not
    // render as a green "Safe" gauge.
    // -------------------------------------------------------------------------
    it('high-scoring BLOCK must produce a BAD overall band (not green/Safe)', () => {
      const raw: RawScanResult = {
        extension_id: 'blockhigh',
        extension_name: 'High Score Blocked',
        scoring_v2: {
          security_score: 92,
          privacy_score: 95,
          governance_score: 90,
          overall_score: 92, // would be GOOD by score alone
          overall_confidence: 0.9,
          decision: 'BLOCK',
          decision_reasons: ['Visa-slot automation detected'],
        },
      };
      const result = normalizeScanResult(raw);
      expect(result.scores.decision).toBe('BLOCK');
      expect(result.scores.overall.band).toBe('BAD');
    });

    it('high-scoring NEEDS_REVIEW must produce at least a WARN overall band', () => {
      const raw: RawScanResult = {
        extension_id: 'reviewhigh',
        extension_name: 'High Score Review',
        scoring_v2: {
          security_score: 88,
          privacy_score: 90,
          governance_score: 85,
          overall_score: 88, // GOOD by score alone
          overall_confidence: 0.6,
          decision: 'NEEDS_REVIEW',
          decision_reasons: ['Insufficient analysis coverage'],
        },
      };
      const result = normalizeScanResult(raw);
      expect(result.scores.decision).toBe('WARN');
      expect(result.scores.overall.band).toBe('WARN');
    });

    it('an allowed report shows a good overall band', () => {
      const raw: RawScanResult = {
        extension_id: 'allowhigh',
        extension_name: 'High Score Allow',
        scoring_v2: {
          security_score: 95,
          privacy_score: 95,
          governance_score: 95,
          overall_score: 95,
          overall_confidence: 0.9,
          decision: 'ALLOW',
          decision_reasons: ['All checks passed'],
        },
      };
      const result = normalizeScanResult(raw);
      expect(result.scores.decision).toBe('ALLOW');
      expect(result.scores.overall.band).toBe('GOOD');
    });

    it('should handle legacy raw result without scoring_v2', () => {
      const result = normalizeScanResult(legacyRawResult);

      expect(result.meta.extensionId).toBe('legacy123');
      // The legacy score is not shown.
      expect(result.scores.overall.score).toBeNull();
      expect(result.scores.security.score).toBeNull();
      expect(result.scores.decision).toBeNull();

      // Should pick up legacy key_findings
      expect(result.keyFindings.length).toBeGreaterThan(0);
    });

    it('should handle a blocked extension without reading its hard gates', () => {
      const result = normalizeScanResult(blockedRawResult);

      expect(result.scores.decision).toBe('BLOCK');
      expect(result.scores.overall.band).toBe('BAD');
      // The engine's gate is not read; the served reason is shown instead.
      expect(result.keyFindings.some(f => f.title === 'Dangerous code pattern detected')).toBe(false);
      expect(result.keyFindings.map(f => f.title)).toEqual(['Dangerous code pattern found']);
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

  describe('error handling', () => {
    it('should throw on missing extension_id', () => {
      expect(() => normalizeScanResult({} as RawScanResult)).toThrow();
    });

    it('should handle null/undefined gracefully with safe variant', () => {
      expect(normalizeScanResultSafe(null as unknown as RawScanResult)).toBeNull();
      expect(normalizeScanResultSafe(undefined as unknown as RawScanResult)).toBeNull();
      expect(normalizeScanResultSafe({} as RawScanResult)).toBeNull();
    });

    it('should not crash on deeply nested missing fields', () => {
      const sparse: RawScanResult = {
        extension_id: 'sparse123',
        governance_bundle: {
          // Empty bundle
        },
        permissions_analysis: {
          // Empty analysis
        },
      };

      const result = normalizeScanResult(sparse);
      expect(result.meta.extensionId).toBe('sparse123');
      expect(result.evidenceIndex).toEqual({});
      expect(result.factorsByLayer.security).toEqual([]);
    });
  });

  describe('band calculation', () => {
    it('overall band reflects the authoritative verdict (Fix #3)', () => {
      // The score is not read: an allowed report is good whatever its number.
      const allowResult = normalizeScanResult({
        extension_id: 'test',
        scoring_v2: { decision: 'ALLOW', overall_score: 40 },
      });
      expect(allowResult.scores.overall.band).toBe('GOOD');
      expect(allowResult.scores.decision).toBe('ALLOW');

      // NEEDS_REVIEW with a mid score stays WARN.
      const warnResult = normalizeScanResult({
        extension_id: 'test',
        scoring_v2: { decision: 'NEEDS_REVIEW', overall_score: 70 },
      });
      expect(warnResult.scores.overall.band).toBe('WARN');

      // A high-scoring BLOCK must NOT render green/Safe: the verdict forces BAD.
      // (Previously this returned GOOD — the audit #3 "green Safe BLOCK" bug.)
      const blockResult = normalizeScanResult({
        extension_id: 'test',
        scoring_v2: { decision: 'BLOCK', overall_score: 80 },
      });
      expect(blockResult.scores.overall.band).toBe('BAD');
    });

  });

  describe('helper functions', () => {
    it('createEmptyReportViewModel should return valid empty model', () => {
      const empty = createEmptyReportViewModel('test123');
      expect(empty.meta.extensionId).toBe('test123');
      expect(empty.meta.name).toBe('Loading...');
      expect(empty.scores.overall.band).toBe('NA');
      expect(empty.keyFindings).toEqual([]);
    });

  });

  describe('key findings extraction', () => {
    it('should fall back to the served reasons when there are no findings', () => {
      const result = normalizeScanResult({
        extension_id: 'test',
        scoring_v2: {
          decision: 'ALLOW',
          reasons: ['Extension passes all checks'],
          security_layer: { factors: [] },
          privacy_layer: { factors: [] },
          governance_layer: { factors: [] },
        },
      });

      expect(result.keyFindings.length).toBeGreaterThan(0);
      expect(result.keyFindings[0].title).toBe('Extension passes all checks');
      expect(result.keyFindings[0].severity).toBe('low');
    });
  });

  describe('permissions extraction', () => {
    it('should identify high-risk permissions', () => {
      const result = normalizeScanResult({
        extension_id: 'test',
        manifest: {
          permissions: ['storage', 'tabs', 'webRequest', 'clipboardRead'],
        },
      });

      expect(result.permissions.highRiskPermissions).toContain('webRequest');
      expect(result.permissions.highRiskPermissions).toContain('clipboardRead');
      expect(result.permissions.highRiskPermissions).not.toContain('storage');
    });

    it('should identify unreasonable permissions', () => {
      const result = normalizeScanResult({
        extension_id: 'test',
        manifest: { permissions: ['scripting'] },
        permissions_analysis: {
          permissions_details: {
            scripting: { is_reasonable: false },
          },
        },
      });

      expect(result.permissions.unreasonablePermissions).toContain('scripting');
    });

    it('should identify broad host patterns', () => {
      const result = normalizeScanResult({
        extension_id: 'test',
        manifest: {
          host_permissions: ['<all_urls>', 'https://specific.com/*'],
        },
      });

      expect(result.permissions.broadHostPatterns).toContain('<all_urls>');
      expect(result.permissions.broadHostPatterns?.length).toBe(1);
    });
  });

  describe('evidence index building', () => {
    it('should extract evidence from governance_bundle.evidence_index', () => {
      const result = normalizeScanResult(completeRawResult);

      expect(result.evidenceIndex['ev_001']).toBeDefined();
      expect(result.evidenceIndex['ev_001'].filePath).toBe('js/content.js');
      expect(result.evidenceIndex['ev_001'].lineStart).toBe(1);
      expect(result.evidenceIndex['ev_001'].snippet).toBeDefined();
    });

    it('should handle missing evidence gracefully', () => {
      const result = normalizeScanResult({
        extension_id: 'test',
        governance_bundle: {},
      });

      expect(result.evidenceIndex).toEqual({});
    });
  });
});

// =============================================================================
// DECISION AUTHORITY CONSUMER CONSISTENCY (ADR 0001)
// =============================================================================

describe('normalizeScanResult - decision authority consistency', () => {
  it('prefers governance_verdict over scoring_v2.decision', () => {
    // Scoring layer says ALLOW, but the governance authority says BLOCK.
    const raw: RawScanResult = {
      extension_id: 'authority1',
      governance_verdict: 'BLOCK',
      scoring_v2: {
        security_score: 80,
        privacy_score: 80,
        governance_score: 80,
        overall_score: 80,
        overall_confidence: 0.9,
        decision: 'ALLOW', // scoring-layer detail only
      },
    };
    const result = normalizeScanResult(raw);
    expect(result.scores.decision).toBe('BLOCK');
  });

  it('prefers governance_bundle.decision.final_verdict over legacy bundle verdict', () => {
    const raw: RawScanResult = {
      extension_id: 'authority2',
      governance_bundle: {
        decision: { final_verdict: 'NEEDS_REVIEW', verdict: 'ALLOW' },
      } as unknown as RawScanResult['governance_bundle'],
      scoring_v2: { overall_score: 90, decision: 'ALLOW' },
    };
    const result = normalizeScanResult(raw);
    // NEEDS_REVIEW normalizes to the 'WARN' band in the VM.
    expect(result.scores.decision).toBe('WARN');
  });

  it('falls back to scoring_v2.decision when no governance verdict exists', () => {
    const raw: RawScanResult = {
      extension_id: 'authority3',
      scoring_v2: { overall_score: 21, decision: 'BLOCK' },
    };
    const result = normalizeScanResult(raw);
    expect(result.scores.decision).toBe('BLOCK');
  });

  it('surfaces insufficient_data so a low-coverage scan is not shown as confidently safe', () => {
    const raw: RawScanResult = {
      extension_id: 'lowcov',
      insufficient_data: true,
      governance_verdict: 'NEEDS_REVIEW',
      final_authority: 'insufficient_data',
      scoring_v2: {
        overall_score: 65,
        overall_confidence: 0.46,
        decision: 'NEEDS_REVIEW',
        insufficient_data: true,
        decision_authority: 'insufficient_data',
      },
    };
    const result = normalizeScanResult(raw);
    expect(result.scores.insufficientData).toBe(true);
    // NEEDS_REVIEW normalizes to the 'WARN' band in the VM.
    expect(result.scores.decision).toBe('WARN');
    expect(result.scores.decisionAuthority).toBe('insufficient_data');
  });
});

// =============================================================================
// LAYER BAND <-> ISSUE ROW CONSISTENCY (Phase 1 follow-up)
// A layer tile must not present as "Safe" (GOOD) when it lists an ISSUE-level
// factor row (severity >= 0.4) — the threshold the LayerModal rows and the tile
// finding-count both use.
// =============================================================================

// =============================================================================
// RUNTIME ASSERTIONS (can be run independently)
// =============================================================================

/**
 * Run runtime assertions to validate normalizer behavior
 * Call this during development/testing to catch issues early
 */
export function runRuntimeAssertions(): void {
  console.log('[normalizeScanResult] Running runtime assertions...');

  // 1. Minimal input should not throw
  try {
    normalizeScanResult(minimalRawResult);
    console.log('✓ Minimal input handled');
  } catch (e) {
    console.error('✗ Minimal input failed:', e);
  }

  // 2. Complete input should produce valid output
  try {
    const result = normalizeScanResult(completeRawResult);
    if (!result.meta.extensionId) throw new Error('Missing extensionId');
    if (typeof result.scores.overall.score !== 'number') throw new Error('Invalid score type');
    console.log('✓ Complete input handled');
  } catch (e) {
    console.error('✗ Complete input failed:', e);
  }

  // 3. Legacy input should work
  try {
    const result = normalizeScanResult(legacyRawResult);
    if (!result.scores.overall.score) throw new Error('Missing legacy score');
    console.log('✓ Legacy input handled');
  } catch (e) {
    console.error('✗ Legacy input failed:', e);
  }

  // 4. Safe variant should not throw
  try {
    normalizeScanResultSafe(null as unknown as RawScanResult);
    normalizeScanResultSafe({} as RawScanResult);
    console.log('✓ Safe variant handled edge cases');
  } catch (e) {
    console.error('✗ Safe variant failed:', e);
  }

  // 5. Empty model should be valid
  try {
    const empty = createEmptyReportViewModel('test');
    if (!empty.scores.overall.band) throw new Error('Missing band');
    console.log('✓ Empty model valid');
  } catch (e) {
    console.error('✗ Empty model failed:', e);
  }

  console.log('[normalizeScanResult] Runtime assertions complete');
}

// Export for use in browser console
if (typeof window !== 'undefined') {
  (window as unknown as Record<string, unknown>).__runNormalizerAssertions = runRuntimeAssertions;
}


// =============================================================================
// NARROW REPORTING/COVERAGE FIX TESTS (audit follow-up)
// =============================================================================

describe('Coverage-cap reasons are promoted into Key Findings', () => {
  it('partial coverage surfaces the coverage reason FIRST (no-code)', () => {
    const raw: RawScanResult = {
      extension_id: 'nocode1234567890abcdefghijklmnop',
      decision_table: { assessments: [{ dimension: 'security', level: 'none', coverage: 'partial' }] },
      scoring_v2: {
        overall_score: 80, decision: 'NEEDS_REVIEW', risk_level: 'low',

        coverage_cap_reason: 'SAST coverage missing; score capped at 80',
        hard_gates_triggered: [],
        security_layer: { layer_name: 'security', score: 85, risk: 0.15, confidence: 0.9,
          factors: [{ name: 'Maintenance', severity: 0.8, confidence: 0.9, weight: 0.1, contribution: 0.072 }] },
        privacy_layer: { layer_name: 'privacy', score: 100, risk: 0, confidence: 1, factors: [] },
        governance_layer: { layer_name: 'governance', score: 100, risk: 0, confidence: 1, factors: [] },
      },
      sast_results: { scan_error: false, files_scanned: 0, sast_findings: {} },
      virustotal_analysis: { enabled: true, files_found_in_vt: 5 },
    } as unknown as RawScanResult;

    const vm = normalizeScanResult(raw);
    // The PRIMARY key finding explains the real reason, not publisher update age.
    expect(vm.keyFindings[0].title).toBe('No analyzable code scanned');
    expect(vm.keyFindings[0].severity).toBe('medium');
    // The engine's publisher-age factor is not read (7.7).
    expect(vm.keyFindings.some((f) => f.title === 'Publisher update age')).toBe(false);
  });

  it('names missing network assessment in coverage findings', () => {
    const vm = normalizeScanResult({
      extension_id: 'synthetic', decision_table: { assessments: [{ dimension: 'security', level: 'none', coverage: 'partial' }] },
      governance_bundle: { signal_pack: { sast: { files_scanned: 5 } } },
    } as RawScanResult);
    expect(vm.keyFindings.some((item) => item.title === 'Network behavior not assessed')).toBe(true);
  });

  it('names partial code coverage in coverage findings', () => {
    const vm = normalizeScanResult({
      extension_id: 'synthetic', decision_table: { assessments: [{ dimension: 'security', level: 'none', coverage: 'partial' }] },
      governance_bundle: { signal_pack: { sast: {
        files_scanned: 5, coverage_state: 'partial', code_files: 8, unanalyzed_files: 3,
      } } },
    } as RawScanResult);
    const finding = vm.keyFindings.find((item) => item.title === 'Partial code coverage');
    expect(finding?.summary).toMatch(/3 of 8 code units were not analyzed/);
  });

  it('asks for a rescan when complete coverage came from an older code inventory', () => {
    const vm = normalizeScanResult({
      extension_id: 'synthetic', decision_table: { assessments: [{ dimension: 'security', level: 'none', coverage: 'partial' }] },
      code_coverage: { status: 'outdated', current: false },
      governance_bundle: { signal_pack: { sast: {
        files_scanned: 5, coverage_state: 'complete', code_files: 5, unanalyzed_files: 0,
      } } },
    } as RawScanResult);
    expect(vm.keyFindings.some((item) => item.title === 'Rescan needed')).toBe(true);
  });

  it('reads the rescan and partial findings from API-shaped reports', () => {
    const titles = (report: unknown) =>
      normalizeScanResult(report as RawScanResult).keyFindings.map((item) => item.title);
    expect(titles(coverageReports.fresh_allow)).not.toContain('Rescan needed');
    expect(titles(coverageReports.saved_previous_inventory_allow)).toContain('Rescan needed');
    expect(titles(coverageReports.partial)).toContain('Partial code coverage');
    expect(titles(coverageReports.partial)).not.toContain('Rescan needed');
  });

  it('SAST failure surfaces "Limited code coverage" as primary', () => {
    const raw: RawScanResult = {
      extension_id: 'defenderlike1234567890abcdefghij',
      decision_table: { assessments: [{ dimension: 'security', level: 'none', coverage: 'partial' }] },
      extension_name: 'Microsoft Defender-like',
      metadata: { last_updated: 'February 15, 2025' },
      scoring_v2: {
        overall_score: 65, decision: 'NEEDS_REVIEW', risk_level: 'medium',

        coverage_cap_reason: 'SAST scan failed or was incomplete; cannot clear as safe without code-analysis coverage',
        hard_gates_triggered: [],
        security_layer: { layer_name: 'security', score: 84, risk: 0.16, confidence: 0.9,
          factors: [{ name: 'Maintenance', severity: 0.8, confidence: 0.9, weight: 0.1, contribution: 0.072, flags: ['stale_extension'] }] },
        privacy_layer: { layer_name: 'privacy', score: 100, risk: 0, confidence: 1, factors: [] },
        governance_layer: { layer_name: 'governance', score: 100, risk: 0, confidence: 1, factors: [] },
      },
      sast_results: { scan_error: true, files_scanned: 0, sast_findings: {} },
      virustotal_analysis: { enabled: true, files_found_in_vt: 5 },
    } as unknown as RawScanResult;

    const vm = normalizeScanResult(raw);
    expect(vm.keyFindings[0].title).toBe('Limited code coverage');
    expect(vm.keyFindings.some((f) => /Update Freshness|Publisher update age/i.test(f.title))).toBe(false);
  });
});

describe('Verdict / risk-label coherence (coherentRiskLevel)', () => {
  it('floors low/none risk under BLOCK and NEEDS_REVIEW', () => {
    expect(coherentRiskLevel('BLOCK', 'low')).toBe('high');
    expect(coherentRiskLevel('BLOCK', 'none')).toBe('high');
    expect(coherentRiskLevel('BLOCK', '')).toBe('high');
    expect(coherentRiskLevel('NEEDS_REVIEW', 'low')).toBe('medium');
    expect(coherentRiskLevel('WARN', 'none')).toBe('medium');
  });

  it('does not downgrade an already-severe level, and passes ALLOW/unrated through', () => {
    expect(coherentRiskLevel('BLOCK', 'high')).toBe('high');
    expect(coherentRiskLevel('NEEDS_REVIEW', 'medium')).toBe('medium');
    expect(coherentRiskLevel('ALLOW', 'low')).toBe('low');
    expect(coherentRiskLevel(null, 'low')).toBe('low');
  });

  it('a BLOCK with a high score never renders a GOOD overall band', () => {
    const raw: RawScanResult = {
      extension_id: 'blockhigh1234567890abcdefghijklmn',
      scoring_v2: { overall_score: 85, decision: 'BLOCK', risk_level: 'low' },
    } as unknown as RawScanResult;
    const vm = normalizeScanResult(raw);
    expect(vm.scores.overall.band).toBe('BAD');
  });

  it('a NEEDS_REVIEW with a high score renders a WARN (never GOOD) overall band', () => {
    const raw: RawScanResult = {
      extension_id: 'reviewhigh1234567890abcdefghijklm',
      scoring_v2: { overall_score: 97, decision: 'NEEDS_REVIEW', risk_level: 'none' },
    } as unknown as RawScanResult;
    const vm = normalizeScanResult(raw);
    expect(vm.scores.overall.band).toBe('WARN');
  });
});

// =============================================================================
// GOVERNANCE-REASON PROMOTION + PUBLISHER-AGE THRESHOLD (audit follow-up #2)
// =============================================================================

describe('Governance review reason is promoted; publisher update age is context', () => {
  it('Bulk URL Opener-style: clipboard governance reason shows first, not publisher update age', () => {
    const raw: RawScanResult = {
      extension_id: 'bulkurlopener1234567890abcdefghij',
      extension_name: 'Bulk URL Opener Extension',
      metadata: { last_updated: 'February 24, 2026' }, // ~134 days -> severity 0.4
      scoring_v2: {
        overall_score: 94, decision: 'ALLOW', risk_level: 'low',
        coverage_cap_applied: false, hard_gates_triggered: [],
        security_layer: { layer_name: 'security', score: 92, risk: 0.08, confidence: 0.9,
          factors: [
            { name: 'Manifest', severity: 0.3, confidence: 0.9, weight: 0.2, contribution: 0.02, flags: ['missing_csp'] },
            { name: 'Maintenance', severity: 0.4, confidence: 0.9, weight: 0.1, contribution: 0.036, flags: ['needs_update'] },
          ] },
        privacy_layer: { layer_name: 'privacy', score: 89, risk: 0.11, confidence: 0.9,
          factors: [{ name: 'CaptureSignals', severity: 0.3, confidence: 0.9, weight: 0.2, contribution: 0.02, flags: ['capture_capability'] }] },
        governance_layer: { layer_name: 'governance', score: 100, risk: 0, confidence: 1, factors: [] },
      },
      governance_bundle: {
        decision: {
          final_verdict: 'NEEDS_REVIEW',
          final_authority: 'score_threshold',
          final_reasons: ['Verify clipboard access is limited to user-initiated copy/paste operations'],
        },
      },
    } as unknown as RawScanResult;

    const vm = normalizeScanResult(raw);
    expect(vm.scores.decision).toBe('WARN'); // NEEDS_REVIEW
    expect(/clipboard/i.test(vm.keyFindings[0].title)).toBe(true);
    // Publisher update age is not a Key Finding, and the engine's factors are not read.
    expect(vm.keyFindings.some((f) => f.title === 'Publisher update age')).toBe(false);
    expect(vm.factorsByLayer.security).toEqual([]);
  });

  it('coverage findings still appear before governance reasons', () => {
    const raw: RawScanResult = {
      extension_id: 'covfirst1234567890abcdefghijklmno',
      decision_table: { assessments: [{ dimension: 'security', level: 'none', coverage: 'partial' }] },
      scoring_v2: {
        overall_score: 80, decision: 'NEEDS_REVIEW', risk_level: 'low',
 hard_gates_triggered: [],
        security_layer: { layer_name: 'security', score: 85, risk: 0.15, confidence: 0.9,
          factors: [{ name: 'Maintenance', severity: 0.8, confidence: 0.9, weight: 0.1, contribution: 0.072 }] },
        privacy_layer: { layer_name: 'privacy', score: 100, risk: 0, confidence: 1, factors: [] },
        governance_layer: { layer_name: 'governance', score: 100, risk: 0, confidence: 1, factors: [] },
      },
      sast_results: { scan_error: false, files_scanned: 0, sast_findings: {} },
      virustotal_analysis: { enabled: true, files_found_in_vt: 5 },
      governance_bundle: { decision: { final_verdict: 'NEEDS_REVIEW', final_reasons: ['Verify clipboard access is limited to user-initiated copy/paste operations'] } },
    } as unknown as RawScanResult;
    const vm = normalizeScanResult(raw);
    expect(vm.keyFindings[0].title).toBe('No analyzable code scanned');
    // governance reason present, publisher age still not shown as HIGH
    expect(vm.keyFindings.some((f) => /clipboard/i.test(f.title))).toBe(true);
  });
});

// =============================================================================
// EVIDENCE-LINKED KEY FINDINGS (audit follow-up)
// =============================================================================

describe('Key Findings evidence links', () => {
  it('governance finding includes rulepack, rule, and reason when present', () => {
    const raw = {
      extension_id: 'govev12345678901abcdefghijklmnop',
      final_verdict: 'NEEDS_REVIEW',
      scoring_v2: { overall_score: 80, decision: 'NEEDS_REVIEW', risk_level: 'low', hard_gates_triggered: [] },
      governance_bundle: { decision: {
        final_verdict: 'NEEDS_REVIEW',
        final_reasons: ['Verify clipboard access is limited to user-initiated copy/paste'],
        action_required: 'Verify clipboard access is limited to user-initiated copy/paste',
        rationale: '1. [CWS_LIMITED_USE::R5] Condition matched. Verdict: NEEDS_REVIEW',
      } },
    } as unknown as RawScanResult;
    const vm = normalizeScanResult(raw);
    const f = vm.keyFindings.find((k) => k.evidence && k.evidence.kind === 'governance' && k.evidence.rulepack);
    expect(f).toBeDefined();
    expect(f!.evidence!.rulepack).toBe('CWS_LIMITED_USE');
    expect(f!.evidence!.ruleId).toBe('R5');
    expect(f!.evidence!.finalReason).toContain('clipboard');
  });

  it('coverage finding includes analyzer and coverage reason', () => {
    const raw = {
      extension_id: 'covev123456789012abcdefghijklmno',
      decision_table: { assessments: [{ dimension: 'security', level: 'none', coverage: 'partial' }] },
      final_verdict: 'NEEDS_REVIEW',
      scoring_v2: { overall_score: 65, decision: 'NEEDS_REVIEW', risk_level: 'medium', hard_gates_triggered: [] },
      sast_results: { scan_error: true, files_scanned: 0, sast_findings: {} },
      virustotal_analysis: { enabled: true, files_found_in_vt: 5 },
    } as unknown as RawScanResult;
    const vm = normalizeScanResult(raw);
    expect(vm.keyFindings[0].title).toBe('Limited code coverage');
    expect(vm.keyFindings[0].evidence!.kind).toBe('coverage');
    expect(vm.keyFindings[0].evidence!.analyzer).toBe('SAST');
    expect(vm.keyFindings[0].evidence!.reason).toContain('SAST');
  });

  it('old payloads without evidence still normalize safely (legacy summary.key_findings)', () => {
    const vm = normalizeScanResult(legacyRawResult);
    expect(vm).toBeDefined();
    expect(vm.keyFindings.length).toBeGreaterThan(0);
    // Legacy findings are summary-only, never crash on missing evidence.
    vm.keyFindings.forEach((k) => {
      if (k.evidence) expect(k.evidence.available).toBe(false);
    });
  });

  it('preserves ordering: coverage first, then the governance reason', () => {
    const raw = {
      extension_id: 'orderev12345678abcdefghijklmnop1',
      decision_table: { assessments: [{ dimension: 'security', level: 'none', coverage: 'partial' }] },
      final_verdict: 'NEEDS_REVIEW',
      metadata: { last_updated: 'January 1, 2024' },
      scoring_v2: {
        overall_score: 65, decision: 'NEEDS_REVIEW', risk_level: 'medium', hard_gates_triggered: [],
        security_layer: { layer_name: 'security', score: 65, risk: 0.35, confidence: 0.9,
          factors: [{ name: 'Maintenance', severity: 0.8, confidence: 0.9, weight: 0.1, contribution: 0.072 }] },
      },
      sast_results: { scan_error: true, files_scanned: 0, sast_findings: {} },
      virustotal_analysis: { enabled: true, files_found_in_vt: 5 },
      governance_bundle: { decision: {
        final_verdict: 'NEEDS_REVIEW',
        final_reasons: ['Verify clipboard access is limited to user-initiated copy/paste'],
        rationale: '[CWS_LIMITED_USE::R5] Condition matched.',
      } },
    } as unknown as RawScanResult;
    const vm = normalizeScanResult(raw);
    expect(vm.keyFindings[0].title).toBe('Limited code coverage');
    const govIdx = vm.keyFindings.findIndex((k) => k.evidence && k.evidence.kind === 'governance' && k.evidence.rulepack);
    const maintIdx = vm.keyFindings.findIndex((k) => k.title === 'Publisher update age');
    expect(govIdx).toBeGreaterThan(0);
    if (maintIdx >= 0) expect(maintIdx).toBeGreaterThan(govIdx);
  });

});

// =============================================================================
// EVIDENCE-LINKED KEY FINDINGS — synthetic-id resolution (audit follow-up)
// =============================================================================

describe('Key Findings synthetic evidence resolution', () => {
  it('SAST-extracted finding (Google Docs style) maps to file + line + snippet', () => {
    const raw = {
      extension_id: 'gdocsev1234567890abcdefghijklmno',
      sast_results: { sast_findings: { 'service_worker_bin_prod.js': [
        { check_id: 'src.extension_shield.config.c2.exfiltration.base64_encoded_data',
          start: { line: 58 }, path: 'service_worker_bin_prod.js',
          extra: { severity: 'WARNING', message: 'Sends encoded data', lines: 'btoa(payload)' } },
      ] } },
      governance_bundle: { signal_pack: { evidence: [
        { evidence_id: 'tool:sast:26605a6f', tool_name: 'sast', file_path: 'service_worker_bin_prod.js', line_start: 58 },
      ] } },
    } as unknown as RawScanResult;
    const findings = extractFindingsByLayer(raw).security;
    const coded = findings.find((f) => f.evidence && f.evidence.filePath === 'service_worker_bin_prod.js');
    expect(coded).toBeDefined();
    expect(coded!.evidence!.available).toBe(true);
    expect(coded!.evidence!.lineStart).toBe(58);
    expect(coded!.evidence!.snippet).toBe('btoa(payload)');
    // no longer "Evidence not linked": there is structured, available evidence
    expect(coded!.evidence!.kind).toBe('sast');
  });

});

// =============================================================================
// EVIDENCE PATH NORMALIZATION — no local filesystem leaks (audit follow-up)
// =============================================================================

const LEAK_FRAGMENTS = ['/Users/', '/home/', 'extensions_storage', 'extracted_'];
const ABS_PATH = '/Users/stanzin/Developer/ExtensionShield/extensions_storage/extracted_ghbmnn.crx_85418/service_worker_bin_prod.js';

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
    expect(toRelativeEvidencePath('/Users/stanzin/secret/app.js')).toBe('app.js');
    expect(toRelativeEvidencePath('C:/Users/dev/ext/background.js')).toBe('background.js');
  });

  it('never emits a local machine/user path fragment', () => {
    for (const p of [ABS_PATH, '/home/ci/extensions_storage/extracted_a/js/x.js', 'C:/Users/d/y.js']) {
      const out = toRelativeEvidencePath(p);
      for (const frag of LEAK_FRAGMENTS) expect(out.includes(frag)).toBe(false);
    }
  });
});

describe('Key Findings evidence display uses relative paths (no local leak)', () => {
  it('SAST finding with an absolute finding.path renders a relative file:line and preserves raw sourceViewerPath', () => {
    const raw = {
      extension_id: 'relpath1234567890abcdefghijklmno',
      sast_results: { sast_findings: { 'service_worker_bin_prod.js': [
        { check_id: 'src.extension_shield.config.c2.exfiltration.base64_encoded_data',
          start: { line: 58 }, path: ABS_PATH,
          extra: { severity: 'WARNING', message: 'Sends encoded data', lines: 'btoa(payload)' } },
      ] } },
      governance_bundle: { signal_pack: { evidence: [
        { evidence_id: 'tool:sast:26605a6f', tool_name: 'sast', file_path: 'service_worker_bin_prod.js', line_start: 58 },
      ] } },
    } as unknown as RawScanResult;
    const coded = extractFindingsByLayer(raw).security.find((f) => f.evidence && f.evidence.available && f.evidence.filePath);
    expect(coded).toBeDefined();
    // Displayed path + label are relative...
    expect(coded!.evidence!.filePath).toBe('service_worker_bin_prod.js');
    expect(coded!.evidence!.label).toBe('service_worker_bin_prod.js:58');
    // ...while the raw path is preserved internally for the source viewer.
    expect(coded!.evidence!.sourceViewerPath).toBe(ABS_PATH);
    // No leak in the displayed fields.
    for (const frag of LEAK_FRAGMENTS) {
      expect(String(coded!.evidence!.filePath).includes(frag)).toBe(false);
      expect(String(coded!.evidence!.label).includes(frag)).toBe(false);
    }
  });

  it('governance rule label is unchanged by path normalization', () => {
    const raw = {
      extension_id: 'govrule1234567890abcdefghijklmno',
      final_verdict: 'NEEDS_REVIEW',
      scoring_v2: { overall_score: 80, decision: 'NEEDS_REVIEW', risk_level: 'low', hard_gates_triggered: [] },
      governance_bundle: { decision: {
        final_verdict: 'NEEDS_REVIEW',
        final_reasons: ['Verify clipboard access'],
        rationale: '[CWS_LIMITED_USE::R5] matched',
      } },
    } as unknown as RawScanResult;
    const vm = normalizeScanResult(raw);
    const gov = vm.keyFindings.find((k) => k.evidence && k.evidence.kind === 'governance' && k.evidence.rulepack);
    expect(gov!.evidence!.label).toBe('Rule CWS_LIMITED_USE::R5');
  });

  it('no key finding evidence field leaks a local path fragment (Obfuscation w/ absolute-looking source)', () => {
    const raw = {
      extension_id: 'noleakkf1234567890abcdefghijklmn',
      final_verdict: 'ALLOW',
      scoring_v2: {
        overall_score: 86, decision: 'ALLOW', risk_level: 'low', hard_gates_triggered: [],
        security_layer: { layer_name: 'security', score: 82, risk: 0.18, confidence: 0.9, factors: [
          { name: 'Obfuscation', severity: 0.9, confidence: 0.9, weight: 0.1, contribution: 0.2, evidence_ids: ['entropy:file:js/jsonpath.js'] },
        ] },
      },
      governance_bundle: { signal_pack: { evidence: [
        { evidence_id: 'tool:entropy:6572', tool_name: 'entropy', file_path: 'js/jsonpath.js' },
      ] } },
    } as unknown as RawScanResult;
    const vm = normalizeScanResult(raw);
    const displayText = vm.keyFindings
      .map((k) => `${k.title} ${k.evidence?.label || ''} ${k.evidence?.filePath || ''}`)
      .join(' | ');
    for (const frag of LEAK_FRAGMENTS) expect(displayText.includes(frag)).toBe(false);
  });
});

describe('Encoded-data wording — pattern, not confirmed exfiltration', () => {
  it('base64 encoded-data SAST finding uses pattern wording + destination clarification', () => {
    const raw = {
      extension_id: 'enc12345678901234abcdefghijklmno',
      sast_results: { sast_findings: { 'sw.js': [
        { check_id: 'src.extension_shield.config.c2.exfiltration.base64_encoded_data',
          start: { line: 58 }, path: 'sw.js',
          extra: { severity: 'WARNING', message: 'Base64 encoding with network transmission', lines: 'btoa(x)' } },
      ] } },
    } as unknown as RawScanResult;
    const enc = extractFindingsByLayer(raw).security.find((f) => f.title === 'Encoded data pattern detected');
    expect(enc).toBeDefined();
    expect(enc!.title === 'Sends encoded data').toBe(false);
    expect(/no confirmed external destination shown/i.test(enc!.summary)).toBe(true);
  });
});
