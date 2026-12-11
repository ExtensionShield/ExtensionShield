import { describe, expect, it } from 'vitest';
import fixtures from '../../../tests/fixtures/consumer_verdicts.json';
import { normalizeScanResult, resolveCoverage } from './normalizeScanResult';
import example from '../pages/research/methodologyExample.json';
import { resolveVerdictDisplay } from './reportDisplay';
import { displayReason } from './scanDecision';

describe('shared API consumer verdict examples', () => {
  it.each(fixtures)('keeps the selected decision tuple for $id', ({ payload, expected, coverage }) => {
    const { scores } = normalizeScanResult(payload);
    // The page shows no score, whatever the payload carries (7.7).
    expect(scores.overall.score).toBeNull();
    expect(scores.decision).toBe(expected.verdict === 'NEEDS_REVIEW' ? 'WARN' : expected.verdict);
    expect(scores.decisionAuthority).toBe(expected.authority);
    expect(scores.reasons).toEqual(expected.reasons.map(displayReason));
    if (coverage) expect(resolveCoverage(payload).level).toBe(coverage);
  });

  it('uses the backend workflow fixture for the public methodology example', () => {
    const fixture = fixtures.find(({ id }) => id === 'coverage_at_80')!;
    expect(example).toEqual({
      overall: fixture.expected.score,
      security: fixture.payload.scoring_v2.security_score,
      privacy: fixture.payload.scoring_v2.privacy_score,
      governance: fixture.payload.scoring_v2.governance_score,
      confidence: fixture.payload.scoring_v2.overall_confidence,
      verdict: fixture.expected.verdict,
      reason: fixture.expected.reasons[0],
    });
  });

  it('distinguishes an unavailable API verdict from a review decision', () => {
    expect(resolveVerdictDisplay(null).key).toBeNull();
    expect(resolveVerdictDisplay('WARN').key).toBe('NEEDS_REVIEW');
  });
});
