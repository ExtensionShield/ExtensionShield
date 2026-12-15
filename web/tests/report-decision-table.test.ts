/** Ported from frontend/src/utils/decisionTable.test.js (master). */
import { describe, it, expect } from 'vitest';
import { claimLabel, readDecisionTable } from '../src/report/model/decisionTable';
import { assessment, record } from './fixtures/report/decisionTableRecord';

describe('readDecisionTable', () => {
  it('returns null when the response has no record', () => {
    expect(readDecisionTable(null)).toBeNull();
    expect(readDecisionTable({})).toBeNull();
    expect(readDecisionTable({ decision_table: 'R4' })).toBeNull();
  });

  it('reads the three assessments in a fixed order', () => {
    const table = readDecisionTable({ decision_table: record() })!;
    expect(table.assessments.map((a) => [a.dimension, a.level, a.coverage])).toEqual([
      ['security', 'none', 'complete'],
      ['privacy', 'concern', 'partial'],
      ['governance', 'note', 'complete'],
    ]);
    expect(table.decidingRow).toBe('R4');
    expect(table.policyVersion).toBe('0+3b9d0bd25b09');
    expect(table.authoritative).toBe(false);
  });

  it('orders findings by level, strongest first', () => {
    const table = readDecisionTable({ decision_table: record() })!;
    expect(table.findings.map((f) => f.level)).toEqual(['concern', 'concern', 'note']);
    expect(table.findings.find((f) => f.claim === 'network_send')).toMatchObject({ label: 'Sends data to external servers', byGrant: true, examples: ['background.js:10'] });
  });

  it('does not read a record from inside the bundle', () => {
    expect(readDecisionTable({ governance_bundle: { decision_table: record() } })).toBeNull();
  });

  it.each([
    ['an unknown verdict', { verdict: 'SAFE' }],
    ['a missing dimension', { assessments: [assessment('security'), assessment('privacy')] }],
    ['an unknown level', { assessments: [assessment('security', 'severe'), assessment('privacy'), assessment('governance')] }],
    ['a repeated dimension', { assessments: [assessment('security'), assessment('security'), assessment('privacy'), assessment('governance')] }],
  ] as [string, Record<string, unknown>][])('shows nothing for %s', (_name, overrides) => {
    expect(readDecisionTable({ decision_table: record(overrides) })).toBeNull();
  });

  it('is authoritative only when the API says so', () => {
    expect(readDecisionTable({ decision_table: record({ authoritative: 'yes' }) })!.authoritative).toBe(false);
    expect(readDecisionTable({ decision_table: record({ authoritative: true }) })!.authoritative).toBe(true);
  });
});

describe('claimLabel', () => {
  it('names a registry claim and a rulepack rule', () => {
    expect(claimLabel('unclassified_code_finding.error')).toBe('Code analysis finding');
    expect(claimLabel('some_new_claim')).toBe('Some new claim');
    // A rule finding shows its own sentence, and never its rule id.
    expect(claimLabel('rulepack.review:CWS_LIMITED_USE::R4', 'Sends data out')).toBe('Sends data out');
    expect(claimLabel('rulepack.review:CWS_LIMITED_USE::R4')).toBe('A policy rule matched');
    expect(claimLabel(undefined)).toBe('Unnamed finding');
  });
});
