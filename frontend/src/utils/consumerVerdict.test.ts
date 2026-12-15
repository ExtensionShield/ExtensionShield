import { describe, expect, it } from 'vitest';
import fixtures from '../../../tests/fixtures/consumer_verdicts.json';
import { normalizeScanResult, resolveCoverage } from './normalizeScanResult';
import { resolveVerdictDisplay } from './reportDisplay';
import { displayReason } from './scanDecision';

describe('shared API consumer verdict examples', () => {
  it.each(fixtures)('keeps the selected decision tuple for $id', ({ payload, expected, coverage }) => {
    const { scores } = normalizeScanResult(payload);
    // The page shows no score, whatever the payload carries.
    expect(scores.overall.score).toBeNull();
    expect(scores.decision).toBe(expected.verdict === 'NEEDS_REVIEW' ? 'WARN' : expected.verdict);
    expect(scores.decisionAuthority).toBe(expected.authority);
    expect(scores.reasons).toEqual(expected.reasons.map(displayReason));
    if (coverage) expect(resolveCoverage(payload).level).toBe(coverage);
  });

  it('distinguishes an unavailable API verdict from a review decision', () => {
    expect(resolveVerdictDisplay(null).key).toBeNull();
    expect(resolveVerdictDisplay('WARN').key).toBe('NEEDS_REVIEW');
  });
});
