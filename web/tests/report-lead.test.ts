import { describe, it, expect } from 'vitest';
import { buildReportLead, ASSESSMENTS_UNAVAILABLE, OLDER_REPORT_NOTICE, ROW_SENTENCE } from '../src/report/model/reportLead';

type Rec = Record<string, unknown>;

interface AssessedRaw {
  final_verdict: string;
  decision_authority: string;
  decision_table: {
    verdict: string;
    deciding_row: string;
    authoritative: unknown;
    policy_version: string;
    assessments: Rec[];
    findings: Rec[];
    reasons?: string[];
  };
  governance_bundle?: Rec;
  code_coverage?: Rec;
}

/** The value, or a thrown error where the JS test would have hit a TypeError. */
function must<T>(value: T | null | undefined): T {
  if (value == null) throw new Error('expected a value');
  return value;
}

const assessed = (verdict: string, row: string, levels: string[], coverage = 'complete', findings: Rec[] = []): AssessedRaw => ({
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

it('the coverage headline reads as agreed', () => {
  expect(ROW_SENTENCE.R5).toBe('This scan couldn’t confirm full coverage, so it needs review.');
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
      ['Privacy', 'No findings in analyzed files', 'Partly analyzed'],
      ['Governance', 'Note', 'Partly analyzed'],
    ]);
    expect(must(lead.tiles[0]).topFindings).toHaveLength(2);
    expect(must(lead.tiles[2]).topFindings).toEqual([]);
  });

  it('never says Nothing found unless the dimension was fully analyzed', () => {
    const lead = buildReportLead(assessed('NEEDS_REVIEW', 'R5', ['none', 'none', 'note'], 'none'));
    expect(lead.tiles.map((t) => [t.levelLabel, t.tone, t.coverageLabel])).toEqual([
      ['Not analyzed', 'neutral', null],
      ['Not analyzed', 'neutral', null],
      ['Note', 'note', 'Not analyzed'],
    ]);
    const full = buildReportLead(assessed('ALLOW', 'R6', ['none', 'none', 'none']));
    expect(full.tiles[0]).toMatchObject({ levelLabel: 'Nothing found', tone: 'none', coverageLabel: 'Fully analyzed' });
    const partial = buildReportLead(assessed('NEEDS_REVIEW', 'R5', ['none', 'none', 'none'], 'partial'));
    expect(partial.tiles[0]).toMatchObject({ levelLabel: 'No findings in analyzed files', tone: 'neutral' });
  });

  it('heads the report with the plain-language rule, never the scanner wording', () => {
    const raw = assessed('NEEDS_REVIEW', 'R4', ['concern', 'none', 'none']);
    raw.decision_table.reasons = ['Sends data to external servers'];
    expect(buildReportLead(raw).reason).toBe('Some findings need a human review before you install.');
    expect(buildReportLead(assessed('NEEDS_REVIEW', 'R5', ['none', 'none', 'none'], 'partial')).reason).toBe(ROW_SENTENCE.R5);
    expect(buildReportLead({ final_verdict: 'BLOCK', final_reasons: ['Remote code'] }).reason).toBe('This older report recorded a finding that blocks this extension.');
  });

  it('shows the public verdict, and assessments only when the record agrees with it', () => {
    const raw = assessed('NEEDS_REVIEW', 'R4', ['concern', 'none', 'none']);
    raw.final_verdict = 'BLOCK';
    const lead = buildReportLead(raw);
    expect(lead.verdict).toBe('BLOCK');
    expect(lead.state).toBe('assessments_unavailable');
    expect(lead.tiles.every((t) => t.levelLabel === ASSESSMENTS_UNAVAILABLE)).toBe(true);
    // The governance decision outranks the top-level field.
    raw.governance_bundle = { decision: { final_verdict: 'NEEDS_REVIEW', final_authority: 'table_concern' } };
    expect(buildReportLead(raw).verdict).toBe('NEEDS_REVIEW');
    expect(buildReportLead(raw).state).toBe('assessed');
    // A score record's decision is the last public source, as everywhere else on the page.
    const scored = buildReportLead({ scoring_v2: { decision: 'BLOCK', decision_authority: 'hard_gate' } });
    expect(scored.verdict).toBe('BLOCK');
    expect(scored.state).toBe('assessments_unavailable');
    // An organization-scoped record has no public verdict.
    expect(buildReportLead({ final_verdict: 'BLOCK', final_authority: 'org_block' }).state).toBe('unavailable');
  });

  it('adds the scope note to an ALLOW and names the coverage row', () => {
    expect(buildReportLead(assessed('ALLOW', 'R6', ['none', 'none', 'note'])).scopeNote).toMatch(/checks performed/);
    expect(buildReportLead(assessed('NEEDS_REVIEW', 'R5', ['none', 'none', 'none'], 'partial')).sentence).toBe(ROW_SENTENCE.R5);
  });

  it('shows an older report without assessments as not assessed, with a rescan notice', () => {
    const lead = buildReportLead({ final_verdict: 'NEEDS_REVIEW', scoring_v2: { security_score: 30, privacy_score: 90 } });
    expect(lead.state).toBe('assessments_unavailable');
    expect(lead.verdictLabel).toBe('Needs review');
    expect(lead.notice).toBe(OLDER_REPORT_NOTICE);
    expect(lead.tiles.map((t) => t.levelLabel)).toEqual([ASSESSMENTS_UNAVAILABLE, ASSESSMENTS_UNAVAILABLE, ASSESSMENTS_UNAVAILABLE]);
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
    expect(lead.state).toBe('assessments_unavailable');
    expect(lead.verdict).toBe('NEEDS_REVIEW');
  });

  it('regression: a practice record with the same verdict still shows Assessments unavailable', () => {
    for (const authoritative of [false, undefined, 'true']) {
      const raw = assessed('NEEDS_REVIEW', 'R4', ['concern', 'none', 'none']);
      raw.decision_table.authoritative = authoritative;
      expect(raw.final_verdict).toBe(raw.decision_table.verdict);
      const lead = buildReportLead(raw);
      expect(lead.state).toBe('assessments_unavailable');
      expect(lead.verdict).toBe('NEEDS_REVIEW');
      expect(lead.tiles.map((t) => t.levelLabel)).toEqual([ASSESSMENTS_UNAVAILABLE, ASSESSMENTS_UNAVAILABLE, ASSESSMENTS_UNAVAILABLE]);
      expect(lead.coverageNote).toBeNull();
    }
  });

  it('never reads the numeric score', () => {
    const base = assessed('NEEDS_REVIEW', 'R4', ['concern', 'none', 'none']);
    const withScores = { ...base, overall_security_score: 12, scoring_v2: { overall_score: 99, security_score: 5 } };
    expect(buildReportLead(withScores)).toEqual(buildReportLead(base));
    const older = { final_verdict: 'BLOCK' };
    expect(buildReportLead({ ...older, overall_security_score: 95 })).toEqual(buildReportLead(older));
  });

  it('has no verdict to lead with when the response carries none', () => {
    expect(buildReportLead({ overall_security_score: 80 })).toMatchObject({
      state: 'unavailable',
      verdictLabel: 'No verdict',
    });
  });
});
