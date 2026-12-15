/**
 * A decision-table record as a scan detail response carries it.
 * Ported from frontend/src/utils/__fixtures__/decisionTableRecord.js (master).
 */

export const assessment = (dimension: string, level = 'none', coverage = 'complete') => ({
  dimension,
  level,
  coverage,
  deciding: [] as string[],
  missing: [] as string[],
});

export const record = (overrides: Record<string, unknown> = {}) => ({
  authoritative: false as unknown,
  verdict: 'NEEDS_REVIEW',
  authority: 'table_concern',
  reasons: ['Network send'],
  deciding_row: 'R4',
  policy_version: '0+3b9d0bd25b09',
  assessments: [
    assessment('security'),
    assessment('privacy', 'concern', 'partial'),
    assessment('governance', 'note'),
  ],
  findings: [
    { id: 'a#1', claim: 'sensitive_permission', dimension: 'privacy', level: 'note', basis: 'declared', grant: false, examples: [] as string[] },
    { id: 'b#1', claim: 'network_send', dimension: 'privacy', level: 'concern', basis: 'static_indicator', grant: true, examples: ['background.js:10'] },
    { id: 'c#1', claim: 'rulepack.review:CWS_LIMITED_USE::R4', dimension: 'governance', level: 'concern', basis: 'declared', grant: true, examples: [] as string[] },
  ],
  ...overrides,
});
