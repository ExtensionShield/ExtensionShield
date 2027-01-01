/** Ported from frontend/src/utils/consumerVerdict.test.ts (master). */
import { describe, expect, it } from 'vitest';
import fixturesJson from './fixtures/report/consumer_verdicts.json';
import example from './fixtures/report/methodologyExample.json';
import { resolveVerdictDisplay } from '../src/report/model/reportDisplay';
import { displayReason, readScanDecision } from '../src/report/model/scanDecision';
import type { RawScanResult } from '../src/report/model/reportTypes';

interface ConsumerVerdictFixture {
  id: string;
  payload: RawScanResult & {
    scoring_v2: { security_score?: number; privacy_score?: number; governance_score?: number; overall_confidence?: number };
  };
  expected: { verdict: string; authority: string; reasons: string[]; score: number | null };
}

const fixtures = fixturesJson as unknown as ConsumerVerdictFixture[];

describe('shared API consumer verdict examples', () => {
  it.each(fixtures)('keeps the selected decision tuple for $id', ({ payload, expected }) => {
    const decision = readScanDecision(payload);
    expect(decision?.verdict ?? null).toBe(expected.verdict);
    expect(decision?.authority ?? null).toBe(expected.authority);
    expect(decision?.reasons ?? []).toEqual(expected.reasons.map(displayReason));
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
