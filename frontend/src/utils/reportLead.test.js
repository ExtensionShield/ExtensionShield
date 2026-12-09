import { describe, it, expect } from 'vitest';
import { buildReportLead, NOT_ASSESSED, OLDER_REPORT_NOTICE } from './reportLead';

const assessed = (verdict, row, levels, coverage = 'complete', findings = []) => ({
  final_verdict: verdict,
  decision_authority: 'table_concern',
  decision_table: {
    verdict,
    deciding_row: row,
    authoritative: true,
    policy_version: '0+3b9d0bd25b09',
    assessments: ['security', 'privacy', 'governance'].map((dimension, i) => ({
      dimension,
      level: levels[i],
      coverage,
      deciding: levels[i] === 'concern' || levels[i] === 'violation' ? ['x'] : [],
    })),
    findings,
  },
});

describe('buildReportLead', () => {
  it('leads an assessed report with the verdict, the row sentence and three tiles', () => {
    const lead = buildReportLead(
      assessed('NEEDS_REVIEW', 'R4', ['concern', 'none', 'note'], 'partial', [
        { id: 'a', claim: 'network_send', dimension: 'security', level: 'concern', basis: 'static_indicator' },
        { id: 'b', claim: 'unusual_domain', dimension: 'security', level: 'concern' },
        { id: 'c', claim: 'secret_read', dimension: 'security', level: 'concern' },
        { id: 'd', claim: 'listing_note', dimension: 'governance', level: 'note' },
      ])
    );
    expect(lead.state).toBe('assessed');
    expect(lead.verdictLabel).toBe('Needs review');
    expect(lead.sentence).toMatch(/human review/);
    expect(lead.tiles.map((t) => [t.title, t.levelLabel, t.coverageLabel])).toEqual([
      ['Security', 'Concern', 'Partly analyzed'],
      ['Privacy', 'Nothing found', 'Partly analyzed'],
      ['Governance', 'Note', 'Partly analyzed'],
    ]);
    expect(lead.tiles[0].topFindings).toHaveLength(2);
    expect(lead.tiles[2].topFindings).toEqual([]);
  });

  it('adds the scope note to an ALLOW and names the coverage row', () => {
    expect(buildReportLead(assessed('ALLOW', 'R6', ['none', 'none', 'note'])).scopeNote).toMatch(/checks performed/);
    expect(buildReportLead(assessed('NEEDS_REVIEW', 'R5', ['none', 'none', 'none'], 'partial')).sentence).toMatch(/could be analyzed/);
  });

  it('shows an older report without assessments as not assessed, with a rescan notice', () => {
    const lead = buildReportLead({ final_verdict: 'NEEDS_REVIEW', scoring_v2: { security_score: 30, privacy_score: 90 } });
    expect(lead.state).toBe('older_report');
    expect(lead.verdictLabel).toBe('Needs review');
    expect(lead.notice).toBe(OLDER_REPORT_NOTICE);
    expect(lead.tiles.map((t) => t.levelLabel)).toEqual([NOT_ASSESSED, NOT_ASSESSED, NOT_ASSESSED]);
  });

  it('explains coverage recorded by an older inventory instead of quoting stale counts', () => {
    const raw = assessed('NEEDS_REVIEW', 'R5', ['none', 'none', 'note'], 'partial');
    raw.code_coverage = { status: 'partial', current: false, code_files: 49, unanalyzed_files: 48 };
    expect(buildReportLead(raw).coverageNote).toMatch(/older version of the scanner/);
    raw.code_coverage = { status: 'partial', current: true, code_files: 49, unanalyzed_files: 2 };
    expect(buildReportLead(raw).coverageNote).toMatch(/^2 of 49 code files were not analyzed/);
    expect(buildReportLead(assessed('ALLOW', 'R6', ['none', 'none', 'none'])).coverageNote).toBeNull();
  });

  it('keeps the recorded reasons of an older BLOCK, as text', () => {
    const lead = buildReportLead({ final_verdict: 'BLOCK', final_reasons: ['Critical code pattern', '', 'Second reason'] });
    expect(lead.reasons).toEqual(['Critical code pattern', 'Second reason']);
  });

  it('treats a record that does not decide as an older report', () => {
    const raw = assessed('ALLOW', 'R6', ['none', 'none', 'none']);
    raw.decision_table.authoritative = false;
    raw.final_verdict = 'NEEDS_REVIEW';
    const lead = buildReportLead(raw);
    expect(lead.state).toBe('older_report');
    expect(lead.verdict).toBe('NEEDS_REVIEW');
  });

  it('never reads the numeric score', () => {
    const base = assessed('NEEDS_REVIEW', 'R4', ['concern', 'none', 'none']);
    const withScores = { ...base, overall_security_score: 12, scoring_v2: { overall_score: 99, security_score: 5 } };
    expect(buildReportLead(withScores)).toEqual(buildReportLead(base));
    const older = { final_verdict: 'BLOCK' };
    expect(buildReportLead({ ...older, overall_security_score: 95 })).toEqual(buildReportLead(older));
  });

  it('has no verdict to lead with when the response carries none', () => {
    expect(buildReportLead({ overall_security_score: 80 }).state).toBe('unavailable');
  });
});
