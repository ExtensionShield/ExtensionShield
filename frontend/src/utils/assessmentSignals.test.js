import { describe, it, expect } from 'vitest';
import {
  readServedAssessments,
  assessmentSignal,
  assessmentSignals,
  verdictRank,
} from './assessmentSignals';
import { enrichScanWithSignals, getSignalDisplayLabel } from './signalMapper';
import { createFallbackScan } from './scanEnrichment';

const ASSESSED = [
  { dimension: 'security', level: 'note', coverage: 'complete', deciding: [], missing: [] },
  { dimension: 'privacy', level: 'concern', coverage: 'complete', deciding: [], missing: [] },
  { dimension: 'governance', level: 'violation', coverage: 'partial', deciding: [], missing: [] },
];

describe('served assessments', () => {
  it('needs all three dimensions with valid values', () => {
    expect(readServedAssessments({ assessments: ASSESSED })).toEqual({
      security: { level: 'note', coverage: 'complete' },
      privacy: { level: 'concern', coverage: 'complete' },
      governance: { level: 'violation', coverage: 'partial' },
    });
    expect(readServedAssessments({ assessments: ASSESSED.slice(0, 2) })).toBeNull();
    expect(readServedAssessments({ assessments: [...ASSESSED, ASSESSED[0]] })).toBeNull();
    expect(readServedAssessments({ assessments: [{ ...ASSESSED[0], level: 'high' }, ...ASSESSED.slice(1)] })).toBeNull();
    expect(readServedAssessments({})).toBeNull();
    expect(readServedAssessments(null)).toBeNull();
  });

  it('claims "Nothing found" only for a fully analyzed dimension', () => {
    expect(assessmentSignal({ level: 'none', coverage: 'complete' })).toMatchObject({ level: 'ok', label: 'Nothing found' });
    expect(assessmentSignal({ level: 'none', coverage: 'partial' })).toMatchObject({ level: 'unknown', label: 'Partly analyzed' });
    expect(assessmentSignal({ level: 'none', coverage: 'none' })).toMatchObject({ level: 'unknown', label: 'Not analyzed' });
    expect(assessmentSignal({ level: 'note', coverage: 'complete' })).toMatchObject({ level: 'ok', label: 'Note' });
    expect(assessmentSignal({ level: 'concern', coverage: 'complete' })).toMatchObject({ level: 'warn', label: 'Concern' });
    expect(assessmentSignal({ level: 'violation', coverage: 'none' })).toMatchObject({ level: 'high', label: 'Violation' });
    expect(assessmentSignal(null)).toMatchObject({ level: 'unknown', label: 'Unavailable' });
  });

  it('ranks verdicts, no verdict lowest', () => {
    expect([verdictRank('BLOCK'), verdictRank('NEEDS_REVIEW'), verdictRank('ALLOW'), verdictRank(null)]).toEqual([2, 1, 0, -1]);
  });
});

describe('list rows read the assessments, never the layer scores', () => {
  // A real shape: the privacy layer score is 21 ("Not safe" by score) while the
  // privacy assessment is a concern (review).
  const row = {
    extension_id: 'abcdefghijklmnopabcdefghijklmnop',
    final_verdict: 'NEEDS_REVIEW',
    assessments: ASSESSED,
    risk_and_signals: { risk: 61, signals: { security: 86, privacy: 21, gov: 75 }, total_findings: 8 },
    scoring_v2: { security_score: 86, privacy_score: 21, governance_score: 75 },
  };

  it('chips follow the assessments', () => {
    const { signals } = enrichScanWithSignals(row, row);
    expect(getSignalDisplayLabel(signals.security_signal)).toBe('Note');
    expect(getSignalDisplayLabel(signals.privacy_signal)).toBe('Concern');
    expect(signals.privacy_signal.level).toBe('warn');
    expect(getSignalDisplayLabel(signals.governance_signal)).toBe('Violation');
    for (const s of Object.values(signals)) expect(s.score).toBeUndefined();
  });

  it('a row without assessments shows Unavailable, not a score band', () => {
    const older = { ...row };
    delete older.assessments;
    const { signals } = enrichScanWithSignals(older, older);
    expect(Object.values(signals).every((s) => s.level === 'unknown' && s.label === 'Unavailable')).toBe(true);
  });

  it('a fallback row never shows green', () => {
    const { signals } = createFallbackScan({ extension_id: 'x' });
    expect(Object.values(signals).every((s) => s.level === 'unknown')).toBe(true);
    expect(assessmentSignals(null).security_signal.label).toBe('Unavailable');
  });
});
