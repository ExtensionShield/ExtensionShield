import React from 'react';
import { describe, it, expect, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import SummaryPanel from './SummaryPanel';

describe('SummaryPanel', () => {
  it('renders the risk callout and provided key findings, and opens evidence on click', () => {
    const onViewEvidence = vi.fn();
    const onViewRiskyPermissions = vi.fn();

    render(
      <SummaryPanel
        scores={{
          overall: { score: 62, band: 'WARN', confidence: 0.81 },
          decision: 'WARN',
          insufficientData: false,
          decisionAuthority: 'coverage_cap',
        }}
        rawScanResult={{
          scoring_v2: { coverage_cap_applied: true },
        }}
        topFindings={[
          {
            title: 'Broad host access',
            summary: 'The extension can run on many pages you visit.',
            severity: 'medium',
            evidenceIds: ['perm:all_urls'],
          },
        ]}
        onViewEvidence={onViewEvidence}
        onViewRiskyPermissions={onViewRiskyPermissions}
      />
    );

    expect(screen.getByText('Needs Review')).toBeInTheDocument();
    expect(screen.getByText('62/100')).toBeInTheDocument();
    expect(screen.getByText('81%')).toBeInTheDocument();
    expect(screen.getByText('Partial coverage')).toBeInTheDocument();
    // Provenance stat (this fixture has no valid store URL -> unverified listing).
    expect(screen.getByText('Unverified listing')).toBeInTheDocument();
    // Decision basis moved into the collapsed "Why is this ...?" disclosure.
    expect(screen.getByText(/Why is this/i)).toBeInTheDocument();
    expect(screen.getByText(/Decision basis:\s*Coverage Cap/i)).toBeInTheDocument();
    // Expert evidence: explicit analyzer status; SAST-missing must read "did not run", never clean.
    expect(screen.getByText('Analyzer coverage')).toBeInTheDocument();
    expect(screen.getAllByText(/did not run/i).length).toBeGreaterThan(0);
    expect(screen.getByText('Broad host access')).toBeInTheDocument();
    expect(screen.getByText('The extension can run on many pages you visit.')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /view evidence/i }));
    expect(onViewEvidence).toHaveBeenCalledWith(['perm:all_urls']);
  });

  it('never contradicts a review verdict with an "appears safe" lead, and shows Partial coverage when SAST did not run', () => {
    render(
      <SummaryPanel
        scores={{
          overall: { score: 80, band: 'WARN', confidence: 0.82 },
          decision: 'WARN',
          insufficientData: false,
        }}
        // LLM one-liner asserts safety, but the authoritative verdict is NEEDS_REVIEW.
        // No sast_results => SAST did not run => coverage must be Partial, not Full.
        rawScanResult={{
          summary: { one_liner: 'This extension appears safe for general use.' },
          scoring_v2: { decision: 'NEEDS_REVIEW', overall_score: 80 },
        }}
      />
    );

    // Verdict-driven headline is shown...
    expect(screen.getByText('Needs Review')).toBeInTheDocument();
    // ...and the contradictory "appears safe" LLM lead is NOT surfaced.
    expect(screen.queryByText(/appears safe for general use/i)).toBeNull();
    // Coverage must never read "Full coverage" when SAST did not run.
    expect(screen.getByText('Partial coverage')).toBeInTheDocument();
    expect(screen.queryByText('Full coverage')).toBeNull();
  });

  it('uses blocked-first wording for a blocking verdict instead of the softer "High Risk" summary', () => {
    render(
      <SummaryPanel
        scores={{
          overall: { score: 42, band: 'BAD', confidence: 0.77 },
          decision: 'BLOCK',
          insufficientData: false,
          reasons: ['Sensitive data may be sent to external servers.'],
        }}
        rawScanResult={{
          scoring_v2: { decision: 'BLOCK', overall_score: 42 },
          sast_results: { files_scanned: 3, sast_findings: {} },
        }}
        topFindings={[
          {
            title: 'Sensitive data transfer risk',
            summary: 'The extension can transmit browsing data to remote services.',
            severity: 'high',
            evidenceIds: [],
          },
        ]}
      />
    );

    expect(screen.getByText('BLOCK')).toBeInTheDocument();
    expect(screen.getByText('Blocked')).toBeInTheDocument();
    expect(screen.getAllByText('Sensitive data may be sent to external servers.')).toHaveLength(2);
    expect(screen.getByText(/Why is this Blocked\?/i)).toBeInTheDocument();
    expect(screen.queryByText('High Risk')).toBeNull();
  });

  it('keeps cached scorecard copy out of the verdict and reason display', () => {
    render(
      <SummaryPanel
        scores={{
          overall: { score: 90, band: 'BAD' },
          decision: 'BLOCK',
          reasons: ['Canonical hard-gate reason'],
        }}
        rawScanResult={{
          report_view_model: {
            scorecard: { score_label: 'SAFE', one_liner: 'Stale score explanation' },
          },
        }}
      />
    );

    expect(screen.queryByText('Stale score explanation')).toBeNull();
    expect(screen.getAllByText('Canonical hard-gate reason').length).toBeGreaterThan(0);
  });

  it('renders summary-only finding evidence without placeholder wording', () => {
    render(
      <SummaryPanel
        scores={{
          overall: { score: 57, band: 'WARN', confidence: 0.7 },
          decision: 'WARN',
        }}
        rawScanResult={{ scoring_v2: { decision: 'NEEDS_REVIEW', overall_score: 57 } }}
        topFindings={[
          {
            title: 'Policy Review',
            summary: 'Potential policy issue needs review.',
            severity: 'medium',
            evidenceIds: [],
            evidence: { available: false, kind: 'summary' },
          },
        ]}
      />
    );

    expect(screen.getByText('Based on summary only')).toBeInTheDocument();
    expect(screen.queryByText(/Evidence: summary only/i)).toBeNull();
  });

  it('high-score review uses the API reason ahead of other evidence', () => {
    render(
      <SummaryPanel
        scores={{
          overall: { score: 89, band: 'WARN', confidence: 0.84 },
          governance: { score: 60, band: 'WARN' },
          decision: 'WARN',
          insufficientData: false,
          reasons: ['SAST coverage missing; score capped at 80'],
        }}
        rawScanResult={{
          scoring_v2: { decision: 'NEEDS_REVIEW', overall_score: 89 },
          sast_results: { files_scanned: 2, sast_findings: {} },
          manifest: { host_permissions: ['<all_urls>'] },
        }}
      />
    );

    const lead = screen.getByText(/High score \(89\/100\), but review recommended because/i);
    expect(lead).toBeInTheDocument();
    expect(lead.textContent).toMatch(/SAST coverage missing/i);
    expect(lead.textContent).not.toMatch(/run on every website/i);
    // Not harsh block language on a review.
    expect(screen.queryByText(/do not install/i)).toBeNull();
  });

  it('explains a governance rulepack verdict as a Policy decision, distinct from the score', () => {
    render(
      <SummaryPanel
        scores={{
          overall: { score: 65, band: 'WARN', confidence: 0.78 },
          decision: 'BLOCK',
          decisionAuthority: 'baseline_governance',
          reasons: ['Block — Limited Use policy requires explicit PII declaration'],
        }}
        rawScanResult={{
          scoring_v2: { decision: 'BLOCK', overall_score: 65 },
          governance_bundle: {
            decision: { final_reasons: ['Block — Limited Use policy requires explicit PII declaration'] },
          },
        }}
        keyFindings={[
          {
            title: 'Limited Use policy',
            severity: 'high',
            layer: 'governance',
            evidence: { kind: 'governance', rulepack: 'CWS_LIMITED_USE', ruleId: 'R2' },
          },
        ]}
      />
    );

    // The verdict basis is surfaced as a governance policy review with its rule id...
    expect(
      screen.getByText(/Decided by Chrome Web Store policy review \(governance rule CWS_LIMITED_USE::R2\)\./i)
    ).toBeInTheDocument();
    // ...and tagged a "Policy decision" so it reads as separate from the numeric score.
    expect(screen.getByText(/Policy decision:/i)).toBeInTheDocument();
  });

  it('says a hard gate decided an older report without reading the score block, and does not tag it a Policy decision', () => {
    render(
      <SummaryPanel
        scores={{
          overall: { score: null, band: 'WARN', confidence: null },
          decision: 'BLOCK',
          decisionAuthority: 'hard_gate',
          reasons: ['Loads and runs code from a remote/external source'],
        }}
        rawScanResult={{
          scoring_v2: { decision: 'BLOCK', overall_score: 85, hard_gates_triggered: ['PURPOSE_MISMATCH'] },
        }}
      />
    );

    expect(screen.getByText(/Decided by a hard security\/privacy gate\./i)).toBeInTheDocument();
    expect(screen.queryByText(/PURPOSE_MISMATCH/)).toBeNull();
    expect(screen.queryByText(/Policy decision:/i)).toBeNull();
  });

  it('names the violation that blocked once the table decides', () => {
    render(
      <SummaryPanel
        scores={{
          overall: { score: null, band: 'BAD', confidence: null },
          decision: 'BLOCK',
          decisionAuthority: 'table_violation',
          reasons: ['Sends credentials or secrets out'],
        }}
        // A non-deciding high finding listed first is not the deciding one.
        keyFindings={[{ title: 'Known malicious behavior', severity: 'high', layer: 'security', evidence: { kind: 'sast' } }]}
        rawScanResult={{ decision_table: {
          verdict: 'BLOCK',
          assessments: [
            { dimension: 'security', level: 'violation', coverage: 'complete', deciding: [], missing: [] },
            { dimension: 'privacy', level: 'violation', coverage: 'complete', deciding: ['v#2'], missing: [] },
            { dimension: 'governance', level: 'none', coverage: 'complete', deciding: [], missing: [] },
          ],
          findings: [
            { id: 'v#1', claim: 'malicious_behavior_confirmed', dimension: 'security', level: 'violation' },
            { id: 'v#2', claim: 'secret_sent_out', dimension: 'privacy', level: 'violation' },
          ],
        } }}
      />
    );
    expect(
      screen.getByText(/Decided by a finding that blocks on its own \(Sends credentials or secrets out\)\./i)
    ).toBeInTheDocument();
  });

  it('labels the number a risk index and names the deciding rule once the table decides', () => {
    render(
      <SummaryPanel
        scores={{
          overall: { score: 85, band: 'GOOD', confidence: 0.9 },
          decision: 'NEEDS_REVIEW',
          reasons: ['a governance rule needs review'],
          decisionAuthority: 'table_concern',
        }}
        rawScanResult={{
          decision_table: {
            assessments: [
              { dimension: 'governance', deciding: ['rulepack.review:CWS_LIMITED_USE::R4#aec60542'] },
            ],
          },
        }}
      />
    );
    expect(screen.getByText('Risk index')).toBeInTheDocument();
    expect(screen.queryByText('Score')).toBeNull();
    expect(screen.getByText(/High risk index \(85\/100\)/)).toBeInTheDocument();
    expect(
      screen.getByText('Decided by findings that need review, including governance rule CWS_LIMITED_USE::R4.')
    ).toBeInTheDocument();
    expect(screen.getByText('Policy decision:')).toBeInTheDocument();
  });

  it('keeps the score label on the weighted chain', () => {
    render(
      <SummaryPanel
        scores={{ overall: { score: 85, band: 'GOOD' }, decision: 'ALLOW', decisionAuthority: 'score_pass' }}
        rawScanResult={{}}
      />
    );
    expect(screen.getByText('Score')).toBeInTheDocument();
    expect(screen.queryByText('Risk index')).toBeNull();
  });
});
