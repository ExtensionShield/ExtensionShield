import { describe, it, expect } from 'vitest';
import coverageReports from './__fixtures__/coverageReports.json';
import {
  resolveVerdictDisplay,
  resolveAnalyzerCoverage,
  resolveIssueOverview,
  severityLabel,
  findingCategory,
  preciseFindingTitle,
  normalizeVerdictKey,
  evidenceCountLabel,
  resolveFindingEvidenceLabel,
  describeDecisionAuthority,
  resolveDecisionAuthorityDisplay,
  resolveEvidenceAvailability,
  resolveScanAvailability,
  resolveStoreStatus,
  GOVERNANCE_SCORE_LABEL,
  POLICY_DECISION_LABEL,
  isTableDecision,
  resolveScoreLabel,
  tableDecidingRule,
  SCORE_INDEX_LABEL,
  SCORE_INDEX_NOTE,
} from './reportDisplay';

const CHROMESTATS_DEFAULT = {
  enabled: true,
  risk_indicators: [],
  total_risk_score: 0,
  overall_risk_level: 'low',
  install_trends: {},
  rating_patterns: {},
  developer_reputation: {},
};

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

describe('resolveAnalyzerCoverage — honest coverage states', () => {
  const at = (rows, key) => rows.find((r) => r.key === key);

  it('SAST scanning 0 files shows "No code scanned", not clean', () => {
    const rows = resolveAnalyzerCoverage({
      governance_bundle: { signal_pack: { sast: { scan_error: false, files_scanned: 0 } } },
    });
    const sast = at(rows, 'sast');
    expect(sast.state).toBe('no_code_scanned');
    expect(sast.coverageLabel).toBe('No code scanned');
    expect(sast.statusText).toMatch(/does not mean the code is clean/i);
  });

  it('SAST error shows Failed', () => {
    const rows = resolveAnalyzerCoverage({
      governance_bundle: { signal_pack: { sast: { scan_error: true, files_scanned: 0 } } },
    });
    expect(at(rows, 'sast').state).toBe('failed');
    expect(at(rows, 'sast').coverageLabel).toBe('Failed');
  });

  it('SAST with scanned files but unknown total says "Analyzed N files", never "Full coverage"', () => {
    const rows = resolveAnalyzerCoverage({
      governance_bundle: { signal_pack: { sast: { scan_error: false, files_scanned: 5 } } },
    });
    const sast = at(rows, 'sast');
    expect(sast.state).toBe('scanned');
    expect(sast.coverageLabel).toBe('Analyzed 5 files');
    expect(sast.coverageLabel).not.toBe('Full coverage');
    expect(sast.tone).toBe('good');
  });

  it('complete package coverage is Full coverage with the file count', () => {
    const rows = resolveAnalyzerCoverage({
      code_coverage: { status: 'complete', current: true },
      governance_bundle: { signal_pack: { sast: {
        scan_error: false, files_scanned: 4, coverage_state: 'complete', coverage_version: 5, code_files: 4, unanalyzed_files: 0,
      } } },
    });
    expect(at(rows, 'sast').state).toBe('full');
    expect(at(rows, 'sast').coverageLabel).toBe('Analyzed 4 of 4 code units');
  });

  it('partial package coverage says how many code units were not analyzed', () => {
    const rows = resolveAnalyzerCoverage({
      governance_bundle: { signal_pack: { sast: {
        scan_error: false, files_scanned: 2, coverage_state: 'partial', code_files: 9, unanalyzed_files: 7,
      } } },
    });
    const sast = at(rows, 'sast');
    expect(sast.state).toBe('partial');
    expect(sast.coverageLabel).toBe('Analyzed 2 of 9 code units');
    expect(sast.statusText).toMatch(/7 code units of 9 were not analyzed/);
  });

  // Reports as the API serves them (tests/api/test_code_coverage_view.py keeps
  // the fixture in step with the backend).
  describe('coverage as stated by the API', () => {
    it('a fresh ALLOW with complete coverage shows complete coverage', () => {
      const report = coverageReports.fresh_allow;
      expect(report.governance_bundle.decision.final_verdict).toBe('ALLOW');
      const sast = at(resolveAnalyzerCoverage(report), 'sast');
      expect(sast.state).toBe('full');
      expect(sast.coverageLabel).toBe('Analyzed 12 of 12 code units');
    });

    it('an ALLOW saved under the previous inventory is in review and needs a rescan', () => {
      const report = coverageReports.saved_previous_inventory_allow;
      expect(report.governance_bundle.decision.final_verdict).toBe('NEEDS_REVIEW');
      const sast = at(resolveAnalyzerCoverage(report), 'sast');
      expect(sast.state).not.toBe('full');
      expect(sast.coverageLabel).toBe('Rescan needed');
    });

    it('a partial scan shows partial coverage', () => {
      const sast = at(resolveAnalyzerCoverage(coverageReports.partial), 'sast');
      expect(sast.state).toBe('partial');
      expect(sast.coverageLabel).toBe('Analyzed 12 of 15 code units');
    });

    it('the inventory version in the report does not decide the label', () => {
      const report = structuredClone(coverageReports.fresh_allow);
      report.governance_bundle.signal_pack.sast.coverage_version = 99;
      expect(at(resolveAnalyzerCoverage(report), 'sast').state).toBe('full');
    });

    it('recorded complete coverage with no statement from the API needs a rescan', () => {
      const report = structuredClone(coverageReports.fresh_allow);
      delete report.code_coverage;
      expect(at(resolveAnalyzerCoverage(report), 'sast').coverageLabel).toBe('Rescan needed');
    });
  });

  it('complete coverage from an older code inventory needs a rescan', () => {
    const rows = resolveAnalyzerCoverage({
      code_coverage: { status: 'outdated', current: false },
      governance_bundle: { signal_pack: { sast: {
        scan_error: false, files_scanned: 4, coverage_state: 'complete', code_files: 4, unanalyzed_files: 0,
      } } },
    });
    const sast = at(rows, 'sast');
    expect(sast.state).not.toBe('full');
    expect(sast.coverageLabel).toBe('Rescan needed');
    expect(sast.statusText).toMatch(/older code inventory/);
  });

  it('a package without code is not described as unscanned code', () => {
    const rows = resolveAnalyzerCoverage({
      governance_bundle: { signal_pack: { sast: {
        scan_error: false, files_scanned: 0, coverage_state: 'no_code', code_files: 0, unanalyzed_files: 0,
      } } },
    });
    expect(at(rows, 'sast').statusText).toMatch(/No JavaScript or WebAssembly files were found/);
    expect(at(rows, 'sast').statusText).not.toMatch(/does not mean the code is clean/);
  });

  it('network is reported as not assessed', () => {
    const rows = resolveAnalyzerCoverage({ governance_bundle: { signal_pack: {} } });
    expect(at(rows, 'network').statusText).toMatch(/Not assessed/);
  });

  it('SAST with a coverage cap still reports the analyzed files', () => {
    const rows = resolveAnalyzerCoverage({
      scoring_v2: { coverage_cap_applied: true },
      governance_bundle: { signal_pack: { sast: { scan_error: false, files_scanned: 2 } } },
    });
    expect(at(rows, 'sast').state).toBe('scanned');
    expect(at(rows, 'sast').coverageLabel).toBe('Analyzed 2 files');
  });

  it('ignores saved provider checks when independent network evidence is missing', () => {
    const rows = resolveAnalyzerCoverage({
      virustotal_analysis: { enabled: true, files_found_in_vt: 5, total_malicious: 8 },
    });
    expect(at(rows, 'network').state).toBe('not_run');
    expect(rows.some((row) => row.key === 'virustotal')).toBe(false);
  });

  it('reports network coverage when the scan saved an independent result', () => {
    const rows = resolveAnalyzerCoverage({
      governance_bundle: { signal_pack: { network: { enabled: true } } },
    });
    expect(at(rows, 'network').state).toBe('scanned');
  });

  it('Chrome Web Store listing with metadata is Full; ChromeStats absent is Not run', () => {
    const rows = resolveAnalyzerCoverage({
      metadata: { user_count: 1000, rating: 4.5, version: '1.0' },
    });
    expect(at(rows, 'listing').state).toBe('full');
    expect(at(rows, 'chromestats').state).toBe('not_run');
  });

  it('a default/empty ChromeStats object is never "Full coverage"', () => {
    const rows = resolveAnalyzerCoverage({
      governance_bundle: { signal_pack: { chromestats: CHROMESTATS_DEFAULT } },
    });
    const cs = at(rows, 'chromestats');
    expect(cs.state).not.toBe('full');
    expect(cs.coverageLabel).not.toBe('Full coverage');
    expect(cs.statusText).toMatch(/no additional chromestats signals/i);
  });

  it('ChromeStats with real signal data is Full coverage', () => {
    const rows = resolveAnalyzerCoverage({
      governance_bundle: { signal_pack: { chromestats: { enabled: true, risk_indicators: ['install-spike'], total_risk_score: 12 } } },
    });
    expect(at(rows, 'chromestats').state).toBe('full');
  });

  it('every row exposes a coverage label and tone, and includes all four analyzers', () => {
    const rows = resolveAnalyzerCoverage({ metadata: {} });
    expect(rows.map((r) => r.key)).toEqual(['sast', 'network', 'listing', 'chromestats']);
    rows.forEach((r) => {
      expect(typeof r.coverageLabel).toBe('string');
      expect(['good', 'warn', 'bad', 'info', 'neutral']).toContain(r.tone);
    });
  });

  it('returns [] for empty input without throwing', () => {
    expect(resolveAnalyzerCoverage(null)).toEqual([]);
    expect(resolveAnalyzerCoverage(undefined)).toEqual([]);
  });
});

describe('finding wording guardrails', () => {
  it('severityLabel uses "Severity" not "Risk"', () => {
    expect(severityLabel('high')).toBe('High Severity');
    expect(severityLabel('high')).not.toMatch(/risk/i);
  });

  it('preciseFindingTitle prefers neutral evidence wording over speculative C2', () => {
    expect(preciseFindingTitle('Potential C2 beacons')).toBe('External network requests detected');
    expect(preciseFindingTitle('Beacons to external servers')).toBe('External network requests detected');
    expect(preciseFindingTitle('Broad host access')).toBe('Broad host access');
  });

  it('preciseFindingTitle renames vague "Code Safety" to something concrete', () => {
    expect(preciseFindingTitle('Code Safety')).toBe('Code patterns need review');
    expect(preciseFindingTitle('code safety')).toBe('Code patterns need review');
  });

  it('evidenceCountLabel uses "item"/"items", never "evidences"', () => {
    expect(evidenceCountLabel(0)).toBe('Evidence not linked');
    expect(evidenceCountLabel(1)).toBe('1 evidence item');
    expect(evidenceCountLabel(2)).toBe('2 evidence items');
    expect(evidenceCountLabel(3)).not.toMatch(/evidences/);
  });

  it('findingCategory maps by title/layer', () => {
    expect(findingCategory({ title: 'External network requests detected' })).toBe('Network');
    expect(findingCategory({ title: 'Permissions broader than necessary' })).toBe('Permissions');
    expect(findingCategory({ title: 'Code Safety', layer: 'security' })).toBe('Code');
  });
});

describe('resolveIssueOverview', () => {
  it('counts by severity and totals', () => {
    const o = resolveIssueOverview([
      { severity: 'high' }, { severity: 'medium' }, { severity: 'low' }, { severity: 'low' },
    ]);
    expect(o).toEqual({ high: 1, medium: 1, low: 2, info: 0, total: 4 });
  });

  it('handles numeric severities and empty input', () => {
    expect(resolveIssueOverview([{ severity: 0.9 }, { severity: 0.5 }]).total).toBe(2);
    expect(resolveIssueOverview([]).total).toBe(0);
  });
});

describe('resolveFindingEvidenceLabel — Key Findings row evidence label', () => {
  it('shows the structured evidence label when there are no resolvable evidence IDs', () => {
    const finding = { title: 'Limited network coverage', evidence: { available: true, label: 'Coverage: independent network analysis unavailable' } };
    expect(resolveFindingEvidenceLabel(finding, 0)).toBe('Evidence: Coverage: independent network analysis unavailable');
  });

  it('shows a SAST file:line structured label when IDs are empty', () => {
    const finding = { title: 'Code Safety', evidence: { available: true, kind: 'sast', label: 'js/content.js:12' } };
    expect(resolveFindingEvidenceLabel(finding, 0)).toBe('Evidence: js/content.js:12');
  });

  it('keeps the existing openable count label when resolvable evidence IDs exist (gates the View evidence button)', () => {
    const finding = { title: 'Code Safety', evidence: { available: true, label: 'js/content.js:12' } };
    expect(resolveFindingEvidenceLabel(finding, 2)).toBe('2 evidence items');
    expect(resolveFindingEvidenceLabel(finding, 1)).toBe('1 evidence item');
  });

  it('shows a non-placeholder summary-only label for available:false findings', () => {
    const finding = { title: 'Passes checks', evidence: { available: false } };
    expect(resolveFindingEvidenceLabel(finding, 0)).toBe('Based on summary only');
  });

  it('shows a reported-reason label when structured evidence exists but has no label (never "not linked")', () => {
    const finding = { title: 'x', evidence: { available: true } };
    expect(resolveFindingEvidenceLabel(finding, 0)).toBe('Based on reported reason only');
  });

  it('shows "Evidence not linked" only when there are no IDs and no structured evidence', () => {
    expect(resolveFindingEvidenceLabel({ title: 'x' }, 0)).toBe('Evidence not linked');
    expect(resolveFindingEvidenceLabel({ title: 'x', evidence: null }, 0)).toBe('Evidence not linked');
    expect(resolveFindingEvidenceLabel(null, 0)).toBe('Evidence not linked');
  });

  it('is label-only and never mutates the finding (ordering/severity unaffected)', () => {
    const finding = { title: 'x', severity: 'high', evidence: { available: true, label: 'Rule CWS_LIMITED_USE::R5' } };
    const before = JSON.stringify(finding);
    resolveFindingEvidenceLabel(finding, 0);
    expect(JSON.stringify(finding)).toBe(before);
  });
});

describe('describeDecisionAuthority — verdict authority explanation', () => {
  it('names a governance rulepack decision with its rule id (Chrome Web Store policy review)', () => {
    expect(
      describeDecisionAuthority('baseline_governance', { rulepack: 'CWS_LIMITED_USE', ruleId: 'R2' })
    ).toBe('Decided by Chrome Web Store policy review (governance rule CWS_LIMITED_USE::R2).');
  });

  it('degrades gracefully when the rule id is unknown', () => {
    expect(describeDecisionAuthority('baseline_governance', {})).toBe(
      'Decided by Chrome Web Store policy review (governance policy rule).'
    );
  });

  it('names the hard gate that drove a block', () => {
    expect(describeDecisionAuthority('hard_gate', { gate: 'SENSITIVE_EXFIL' })).toBe(
      'Decided by a hard security/privacy gate (SENSITIVE_EXFIL).'
    );
  });

  it('reads a coverage-capped score threshold as a coverage limitation, not a threat', () => {
    expect(describeDecisionAuthority('score_threshold', { coverageCapApplied: true })).toBe(
      'Limited by analysis coverage; needs review.'
    );
    expect(describeDecisionAuthority('score_threshold', { coverageCapApplied: false })).toBe(
      'Decided by overall score threshold.'
    );
  });

  it('treats insufficient-data / low-confidence as coverage limitations', () => {
    expect(describeDecisionAuthority('insufficient_data')).toBe('Limited by analysis coverage; needs review.');
    expect(describeDecisionAuthority('low_confidence')).toBe('Limited by analysis coverage; needs review.');
  });

  it('reports a clean pass and organization overrides', () => {
    expect(describeDecisionAuthority('score_pass')).toBe('No blocking issue in the checks performed.');
    expect(describeDecisionAuthority('org_block')).toBe('Decided by organization policy (blocklist).');
    expect(describeDecisionAuthority('org_allow_exception')).toBe('Decided by organization policy (allow exception).');
  });

  it('returns null for an unrecognized authority token', () => {
    expect(describeDecisionAuthority('coverage_cap')).toBeNull();
    expect(describeDecisionAuthority(undefined)).toBeNull();
  });
});

describe('resolveDecisionAuthorityDisplay — full authority element model', () => {
  it('flags only a governance rulepack outcome as a Policy decision (distinct from the governance score)', () => {
    const gov = resolveDecisionAuthorityDisplay('baseline_governance', { rulepack: 'CWS_LIMITED_USE', ruleId: 'R2' });
    expect(gov.isPolicyDecision).toBe(true);
    expect(gov.description).toMatch(/Chrome Web Store policy review/);

    const gate = resolveDecisionAuthorityDisplay('hard_gate', { gate: 'PURPOSE_MISMATCH' });
    expect(gate.isPolicyDecision).toBe(false);

    // The score and the policy decision are labelled as separate concepts.
    expect(GOVERNANCE_SCORE_LABEL).toBe('Governance score');
    expect(POLICY_DECISION_LABEL).toBe('Policy decision');
  });

  it('gives a humanized fallback label (and null description) for unknown authorities', () => {
    const d = resolveDecisionAuthorityDisplay('coverage_cap');
    expect(d.description).toBeNull();
    expect(d.fallbackLabel).toBe('Coverage Cap');
    expect(d.isPolicyDecision).toBe(false);
  });

  it('returns null when there is no authority', () => {
    expect(resolveDecisionAuthorityDisplay(null)).toBeNull();
    expect(resolveDecisionAuthorityDisplay('')).toBeNull();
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
      chromestats: {
        enabled: true, risk_indicators: ['x'], total_risk_score: 5,
        install_trends: { m: 1 }, rating_patterns: {}, developer_reputation: {},
      },
    },
  },
};

describe('resolveEvidenceAvailability — coverage-derived evidence presence', () => {
  it('reports every evidence source ABSENT for an unavailable extension', () => {
    const ev = resolveEvidenceAvailability(UNAVAILABLE_PAYLOAD);
    expect(ev).toEqual({
      code: false, network: false, threatIntel: false, listing: false, manifest: false,
    });
  });

  it('reports the store listing PRESENT for a package-download-only failure', () => {
    const ev = resolveEvidenceAvailability(PARTIAL_LISTING_PAYLOAD);
    expect(ev.listing).toBe(true);
    // The package still could not be analyzed.
    expect(ev.code).toBe(false);
    expect(ev.manifest).toBe(false);
  });

  it('reports every evidence source PRESENT for a valid full scan', () => {
    const ev = resolveEvidenceAvailability(FULL_SCAN_PAYLOAD);
    expect(ev).toEqual({
      code: true, network: true, threatIntel: true, listing: true, manifest: true,
    });
  });

  it('a full scan with ChromeStats absent still reports the other sources present', () => {
    const noCs = {
      ...FULL_SCAN_PAYLOAD,
      governance_bundle: { signal_pack: {
        sast: { files_scanned: 3 },
        network: { enabled: true },
      } },
    };
    const ev = resolveEvidenceAvailability(noCs);
    expect(ev.threatIntel).toBe(false); // ChromeStats did not run
    expect(ev.code).toBe(true);
    expect(ev.network).toBe(true);
    expect(ev.listing).toBe(true);
    expect(ev.manifest).toBe(true);
  });

  it('defaults to "all present" for a null/garbage payload (never mass-marks Not analyzed)', () => {
    expect(resolveEvidenceAvailability(null)).toEqual({
      code: true, network: true, threatIntel: true, listing: true, manifest: true,
    });
  });
});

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

// The decision table's authorities replace the weighted-score chain's after the
// switch. Each says at least what the authority it replaces said: a table
// violation names the gate, a table decision names the governance rule, and a
// rule-decided table verdict carries the Policy decision tag.
describe('decision table authorities beside the authorities they replace', () => {
  const gateContext = { gate: 'SENSITIVE_EXFIL' };
  const ruleContext = { rulepack: 'CWS_LIMITED_USE', ruleId: 'R2' };

  it('gives every table authority a sentence, never the humanized fallback', () => {
    for (const authority of ['table_pass', 'table_violation', 'table_concern', 'table_coverage']) {
      const display = resolveDecisionAuthorityDisplay(authority, { ...gateContext, ...ruleContext });
      expect(display.description).toEqual(expect.any(String));
      expect(display.description.length).toBeGreaterThan(0);
    }
  });

  it('reads a table pass exactly as a score pass', () => {
    expect(describeDecisionAuthority('table_pass')).toBe(describeDecisionAuthority('score_pass'));
  });

  it('reads a table coverage review exactly as the coverage limitations it replaces', () => {
    const coverage = describeDecisionAuthority('table_coverage');
    expect(coverage).toBe('Limited by analysis coverage; needs review.');
    expect(coverage).toBe(describeDecisionAuthority('low_confidence'));
    expect(coverage).toBe(describeDecisionAuthority('score_threshold', { coverageCapApplied: true }));
  });

  it('names the gate on a table violation, as a hard gate does', () => {
    expect(describeDecisionAuthority('hard_gate', gateContext)).toContain('SENSITIVE_EXFIL');
    expect(describeDecisionAuthority('table_violation', gateContext)).toBe(
      'Decided by a finding that blocks on its own (SENSITIVE_EXFIL).'
    );
    expect(describeDecisionAuthority('table_violation')).toBe('Decided by a finding that blocks on its own.');
  });

  it('names the governance rule on a table decision, as baseline governance does', () => {
    expect(describeDecisionAuthority('baseline_governance', ruleContext)).toContain('CWS_LIMITED_USE::R2');
    expect(describeDecisionAuthority('table_concern', ruleContext)).toBe(
      'Decided by findings that need review, including governance rule CWS_LIMITED_USE::R2.'
    );
    expect(describeDecisionAuthority('table_violation', ruleContext)).toBe(
      'Decided by a finding that blocks on its own: governance rule CWS_LIMITED_USE::R2.'
    );
    expect(describeDecisionAuthority('table_concern')).toBe('Decided by a finding that needs review.');
  });

  it('tags a rule-decided table verdict as a policy decision, and nothing else', () => {
    expect(resolveDecisionAuthorityDisplay('baseline_governance', ruleContext).isPolicyDecision).toBe(true);
    expect(resolveDecisionAuthorityDisplay('table_concern', ruleContext).isPolicyDecision).toBe(true);
    expect(resolveDecisionAuthorityDisplay('table_violation', ruleContext).isPolicyDecision).toBe(true);
    expect(resolveDecisionAuthorityDisplay('table_violation', { ...ruleContext, ...gateContext }).isPolicyDecision).toBe(false);
    expect(resolveDecisionAuthorityDisplay('table_concern').isPolicyDecision).toBe(false);
    for (const authority of ['table_pass', 'table_coverage']) {
      expect(resolveDecisionAuthorityDisplay(authority, ruleContext).isPolicyDecision).toBe(false);
    }
  });
});

describe('the number once the table decides', () => {
  it('labels it a risk index only when a table authority decided', () => {
    expect(isTableDecision('table_concern')).toBe(true);
    expect(isTableDecision('score_threshold')).toBe(false);
    expect(isTableDecision(null)).toBe(false);
    expect(resolveScoreLabel('table_pass')).toBe(SCORE_INDEX_LABEL);
    expect(resolveScoreLabel('score_pass')).toBe('Score');
    expect(resolveScoreLabel(undefined)).toBe('Score');
    expect(SCORE_INDEX_NOTE).toMatch(/does not set the verdict/);
  });

  it('reads the governance rule from the table\'s deciding findings', () => {
    const record = {
      assessments: [
        { dimension: 'security', deciding: ['unclassified_code_finding.error#8535978a'] },
        { dimension: 'governance', deciding: ['key_capture#2d8c2e0e', 'rulepack.review:CWS_LIMITED_USE::R4#aec60542'] },
      ],
    };
    expect(tableDecidingRule(record)).toBe('CWS_LIMITED_USE::R4');
    expect(tableDecidingRule({ assessments: [{ deciding: ['rulepack.advisory:ENTERPRISE_GOV_BASELINE::R11#1'] }] })).toBeNull();
    expect(tableDecidingRule({ assessments: [{ deciding: ['rulepack.block:ENTERPRISE_GOV_BASELINE::R2#1'] }] })).toBe('ENTERPRISE_GOV_BASELINE::R2');
    expect(tableDecidingRule(null)).toBeNull();
  });
});
