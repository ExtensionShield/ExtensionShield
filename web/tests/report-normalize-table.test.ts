/**
 * Ported from frontend/src/utils/normalizeScanResult.table.test.ts (master).
 * The report page reads only what stays served once the score fields go:
 * the decision table's record, the served reasons, coverage and the rescan state.
 */
import { describe, expect, it } from 'vitest';
import { extractFindingsByLayer, normalizeScanResult, tableKeyFindings } from '../src/report/model/normalizeScanResult';
import { readScanDecision, readScanLimitations } from '../src/report/model/scanDecision';
import type { RawScanResult } from '../src/report/model/reportTypes';

const CAPPED = 'SAST coverage missing; score capped at 80';
const NOT_ANALYZED = 'SAST coverage missing; code was not analyzed';

const assessments = (levels: Record<string, string>, coverage = 'complete') =>
  ['security', 'privacy', 'governance'].map((dimension) => ({
    dimension, level: levels[dimension] ?? 'none', coverage, deciding: [] as string[], missing: [] as string[],
  }));

function tableReport(findings: object[], overrides: Partial<Record<string, unknown>> = {}): RawScanResult {
  return {
    extension_id: 'tabletabletabletabletabletableab',
    final_verdict: 'NEEDS_REVIEW',
    governance_bundle: {
      decision: { final_verdict: 'NEEDS_REVIEW', final_authority: 'table_concern', final_reasons: [] },
    },
    decision_table: {
      verdict: 'NEEDS_REVIEW',
      authoritative: true,
      assessments: assessments({ security: 'concern', privacy: 'concern' }),
      findings,
    },
    ...overrides,
  } as unknown as RawScanResult;
}

describe('key findings from the decision table', () => {
  it('lists violations first as high, then up to three concerns, deciding ones first', () => {
    const raw = tableReport([
      { id: 'c#1', claim: 'key_capture', dimension: 'privacy', level: 'concern' },
      { id: 'c#2', claim: 'network_send', dimension: 'privacy', level: 'concern', examples: ['bg.js:12'] },
      { id: 'c#3', claim: 'secret_read', dimension: 'security', level: 'concern' },
      { id: 'c#4', claim: 'restricted_permission', dimension: 'governance', level: 'concern' },
      { id: 'v#1', claim: 'secret_sent_out', dimension: 'privacy', level: 'violation' },
      { id: 'n#1', claim: 'network_permission', dimension: 'privacy', level: 'note' },
      { id: 'r#1', claim: 'rulepack.review:CWS_LIMITED_USE::R4', dimension: 'governance', level: 'concern', title: 'Sends data out, and the listing declares no third parties' },
    ]);
    ((raw as unknown as Record<string, unknown>).decision_table as { assessments: { deciding: string[] }[] }).assessments[1]!.deciding = ['v#1', 'c#2'];
    const titles = normalizeScanResult(raw).keyFindings.map((f) => `${f.severity}:${f.title}`);
    expect(titles).toEqual([
      'high:Sends credentials or secrets out',
      'medium:Sends data to external servers',
      // Then the others in the table's own order (level, then title).
      'medium:Captures key presses',
      'medium:Reads credentials or secrets',
    ]);
  });

  it('gives a permission finding its manifest facts, in its own layer', () => {
    const [finding] = tableKeyFindings(tableReport([
      { id: 'p#1', claim: 'undisclosed_data_exposure', dimension: 'privacy', level: 'concern',
        facts: [{ source: 'manifest', item: 'broad host access' }, { source: 'manifest', item: 'tabs' }] },
    ]));
    expect(finding!.layer).toBe('privacy');
    expect(finding!.title).toBe('Can reach sensitive data and send it out');
    expect(finding!.evidence).toEqual({ kind: 'manifest', available: true, label: 'manifest: broad host access, tabs' });
    expect(finding!.summary).toBe('Can reach sensitive data and send it out: manifest: broad host access, tabs');
  });

  it('gives a rule finding its sentence and what it matched, and shows two rules on one fact once', () => {
    const matched = [{ source: 'policy rule', item: 'Sensitive APIs detected: tabCapture' }];
    const findings = tableKeyFindings(tableReport([
      { id: 'r#1', claim: 'rulepack.review:CWS_LIMITED_USE::R9', dimension: 'governance', level: 'concern', title: 'Uses a sensitive browser API', facts: matched },
      { id: 'r#2', claim: 'rulepack.review:ENTERPRISE_GOV_BASELINE::R5', dimension: 'governance', level: 'concern', title: 'Uses a sensitive browser API', facts: matched },
    ]));
    expect(findings).toHaveLength(1);
    expect(findings[0]!.title).toBe('Uses a sensitive browser API');
    expect(findings[0]!.evidence).toMatchObject({
      kind: 'governance', available: true, label: 'Sensitive APIs detected: tabCapture',
      rulepack: 'CWS_LIMITED_USE', ruleId: 'R9',
    });
    expect(JSON.stringify(findings)).not.toMatch(/Governance rule/);
  });

  it('names a missing listing item as missing', () => {
    const [finding] = tableKeyFindings(tableReport([
      { id: 'l#1', claim: 'no_privacy_policy', dimension: 'privacy', level: 'concern', facts: [{ source: 'store listing', item: 'privacy policy' }] },
    ]));
    expect(finding!.evidence?.label).toBe('store listing: no privacy policy link');
  });

  it('points a finding at its first file and line', () => {
    const [finding] = tableKeyFindings(tableReport([
      { id: 'c#1', claim: 'network_send', dimension: 'privacy', level: 'concern', examples: ['js/bg.js:12', 'js/bg.js:40'] },
    ]));
    expect(finding!.layer).toBe('privacy');
    expect(finding!.evidence).toMatchObject({ kind: 'sast', available: true, filePath: 'js/bg.js', lineStart: 12 });
    expect(finding!.summary).toBe('Sends data to external servers: js/bg.js:12, js/bg.js:40');
  });

  it('names a claim it has no title for by the claim itself', () => {
    const [finding] = tableKeyFindings(tableReport([
      { id: 'c#1', claim: 'some_new_claim', dimension: 'security', level: 'concern' },
    ]));
    expect(finding!.title).toBe('Some new claim');
  });

  it('shows the governance rule reason when no violation was found', () => {
    const raw = tableReport([], {
      governance_bundle: { decision: {
        final_verdict: 'NEEDS_REVIEW', final_authority: 'table_concern',
        final_reasons: ['Review — Limited Use requires an explicit third-party data sharing declaration'],
      } },
    });
    expect(normalizeScanResult(raw).keyFindings[0]!.title).toMatch(/^Review — Limited Use/);
  });

  it('does not read the engine gates or factors in scoring_v2', () => {
    const raw = tableReport([], {
      scoring_v2: {
        decision: 'NEEDS_REVIEW',
        hard_gates_triggered: ['PURPOSE_MISMATCH'],
        security_layer: { factors: [{ name: 'Obfuscation', severity: 0.9, contribution: 1 }] },
        gate_results: [{ gate_id: 'PURPOSE_MISMATCH', triggered: true, decision: 'WARN' }],
      },
    });
    const vm = normalizeScanResult(raw);
    expect(vm.keyFindings.some((f) => /stated purpose|Hidden Code/.test(f.title))).toBe(false);
    expect(vm.factorsByLayer).toEqual({ security: [], privacy: [], governance: [] });
  });
});

describe('layer lists and bands', () => {
  it('lists the table findings by layer, and obfuscated files under security', () => {
    const raw = tableReport([
      { id: 'c#1', claim: 'network_send', dimension: 'privacy', level: 'concern' },
      { id: 'c#2', claim: 'restricted_permission', dimension: 'governance', level: 'concern' },
    ], { governance_bundle: { signal_pack: { entropy: { suspected_obfuscation_files: ['a.js', 'b.js'] } } } });
    const layers = extractFindingsByLayer(raw);
    expect(layers.privacy.map((f) => f.title)).toEqual(['Sends data to external servers']);
    expect(layers.governance.map((f) => f.title)).toEqual(['Requests a restricted permission']);
    const hidden = layers.security.find((f) => f.title === 'Hidden Code');
    expect(hidden?.summary).toBe('2 files look obfuscated: a.js, b.js');
  });

  it("takes each layer's band from the table's level", () => {
    const raw = tableReport([]);
    ((raw as unknown as Record<string, unknown>).decision_table as { assessments: object[] }).assessments = [
      { dimension: 'security', level: 'violation', coverage: 'complete', deciding: [], missing: [] },
      { dimension: 'privacy', level: 'concern', coverage: 'complete', deciding: [], missing: [] },
      { dimension: 'governance', level: 'note', coverage: 'complete', deciding: [], missing: [] },
    ];
    const { scores } = normalizeScanResult(raw);
    expect([scores.security.band, scores.privacy.band, scores.governance.band]).toEqual(['BAD', 'WARN', 'GOOD']);
  });

  it('shows a layer it could not analyze as not assessed, and one analyzed in part never as good', () => {
    const raw = tableReport([]);
    ((raw as unknown as Record<string, unknown>).decision_table as { assessments: object[] }).assessments = [
      { dimension: 'security', level: 'none', coverage: 'none', deciding: [], missing: ['SAST did not run'] },
      { dimension: 'privacy', level: 'note', coverage: 'partial', deciding: [], missing: [] },
      { dimension: 'governance', level: 'concern', coverage: 'partial', deciding: [], missing: [] },
    ];
    const { scores } = normalizeScanResult(raw);
    expect([scores.security.band, scores.privacy.band, scores.governance.band]).toEqual(['NA', 'WARN', 'WARN']);
  });

  it('shows a finding made without code coverage by its level', () => {
    const raw = tableReport([]);
    ((raw as unknown as Record<string, unknown>).decision_table as { assessments: object[] }).assessments = [
      { dimension: 'security', level: 'violation', coverage: 'none', deciding: [], missing: [] },
      { dimension: 'privacy', level: 'concern', coverage: 'none', deciding: [], missing: [] },
      { dimension: 'governance', level: 'note', coverage: 'complete', deciding: [], missing: [] },
    ];
    const { scores } = normalizeScanResult(raw);
    expect([scores.security.band, scores.privacy.band, scores.governance.band]).toEqual(['BAD', 'WARN', 'GOOD']);
  });

  it('shows a layer without an assessment as not assessed, never low', () => {
    const { scores } = normalizeScanResult({
      extension_id: 'noassessmentnoassessmentnoassess',
      governance_bundle: { decision: { final_verdict: 'ALLOW', final_authority: 'score_pass', final_reasons: [] } },
      scoring_v2: { security_layer: { risk_level: 'low', score: 95 } },
    } as unknown as RawScanResult);
    expect([scores.security.band, scores.privacy.band, scores.governance.band]).toEqual(['NA', 'NA', 'NA']);
  });
});

describe('coverage and rescan state', () => {
  it('shows a coverage finding when the table recorded partial coverage', () => {
    const raw = tableReport([], { governance_bundle: { signal_pack: { sast: { files_scanned: 3 } } } });
    ((raw as unknown as Record<string, unknown>).decision_table as { assessments: object[] }).assessments = assessments({}, 'partial');
    expect(normalizeScanResult(raw).keyFindings.some((f) => f.evidence?.kind === 'coverage')).toBe(true);
  });

  it('shows a coverage finding without a table record when a coverage reason is served', () => {
    const raw = {
      extension_id: 'notablenotablenotablenotablenota',
      governance_bundle: { decision: {
        final_verdict: 'NEEDS_REVIEW', final_authority: 'rescan_required',
        final_reasons: ['Rescan needed: this report was made before the current checks.', NOT_ANALYZED],
      } },
      sast_results: { files_scanned: 0, sast_findings: {} },
    } as unknown as RawScanResult;
    const vm = normalizeScanResult(raw);
    expect(vm.keyFindings[0]!.title).toBe('No analyzable code scanned');
    expect(vm.keyFindings.some((f) => f.title.startsWith('Rescan needed'))).toBe(true);
  });

  it('treats an unverifiable saved report as its rescan state, not a coverage finding of its own', () => {
    const unverified = 'Saved independent analysis could not be verified. Manual review is required.';
    const raw = {
      extension_id: 'unverifiedunverifiedunverifiedun',
      governance_bundle: { decision: {
        final_verdict: 'NEEDS_REVIEW', final_authority: 'rescan_required', replay_status: 'incomplete',
        final_reasons: ['Rescan needed: this report was made before the current checks.', unverified,
          'Stored scan evidence is incomplete; manual review is required.'],
      } },
    } as unknown as RawScanResult;
    expect(readScanLimitations(raw).reasons).toEqual([unverified]);
    const titles = normalizeScanResult(raw).keyFindings.map((f) => f.title);
    expect(titles).toEqual([
      'Rescan needed: this report was made before the current checks.',
      'Stored scan evidence is incomplete; manual review is required.',
    ]);
  });
});

describe('retired score wording', () => {
  const capped = {
    extension_id: 'cappedcappedcappedcappedcappedca',
    governance_bundle: { decision: {
      final_verdict: 'NEEDS_REVIEW', final_authority: 'rescan_required', final_reasons: [CAPPED],
    } },
    scoring_v2: { decision: 'NEEDS_REVIEW', reasons: [CAPPED], decision_reasons: [`${CAPPED}. Overall score: 80/100`] },
  } as unknown as RawScanResult;

  it('rewords the capped reason wherever it is shown, and never drops it', () => {
    const vm = normalizeScanResult(capped);
    expect(readScanDecision(capped)?.reasons).toEqual([NOT_ANALYZED]);
    expect(vm.scores.reasons).toEqual([NOT_ANALYZED]);
    expect(readScanLimitations(capped).reasons).toEqual([NOT_ANALYZED]);
    expect(JSON.stringify(vm)).not.toContain('score capped');
    expect(JSON.stringify(vm)).not.toContain('Overall score');
  });
});

describe('the page does not change when the API stops serving the score fields', () => {
  const served = tableReport([
    { id: 'c#1', claim: 'network_send', dimension: 'privacy', level: 'concern' },
  ], {
    overall_risk: 'medium',
    governance_bundle: {
      decision: { final_verdict: 'NEEDS_REVIEW', final_authority: 'table_concern', final_reasons: ['A reason'] },
      scoring_v2: { decision: 'NEEDS_REVIEW', reasons: ['A reason'], decision_authority: 'table_concern' },
    },
    scoring_v2: { decision: 'NEEDS_REVIEW', reasons: ['A reason'], decision_authority: 'table_concern' },
    risk_and_signals: { total_findings: 1 },
  });
  const withScore = {
    ...served,
    overall_security_score: 61, security_score: 61, privacy_score: 40, governance_score: 90, overall_confidence: 0.8,
    risk_and_signals: { risk: 61, signals: { security: 61 }, total_findings: 1 },
    scoring_v2: {
      ...(served.scoring_v2 as object), overall_score: 61, risk_level: 'medium', decision_reasons: ['Overall score: 61/100'],
      coverage_cap_applied: true, hard_gates_triggered: ['SENSITIVE_EXFIL'],
      privacy_layer: { score: 40, factors: [{ name: 'PermissionCombos', severity: 0.9, contribution: 1 }] },
    },
    report_view_model: { scorecard: { score: 61, one_liner: 'Scored 61' }, highlights: { why_this_score: ['61'] } },
  } as unknown as RawScanResult;

  it('renders the same view model with and without them', () => {
    expect(normalizeScanResult(withScore)).toEqual(normalizeScanResult(served));
    expect(extractFindingsByLayer(withScore)).toEqual(extractFindingsByLayer(served));
  });
});
