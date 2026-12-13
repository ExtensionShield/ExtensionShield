import { describe, expect, it } from 'vitest';
import { extractFindingsByLayer } from './normalizeScanResult';

const checks = [
  { check: 'Host access scope', status: 'PASS', note: 'Limited host access.' },
  { check: 'Sensitive data access capabilities', status: 'WARN', note: 'Some sensitive read capabilities are present.' },
];

const governanceTitles = (raw: object) =>
  extractFindingsByLayer(raw as never).governance.map((f) => f.title);

describe('governance checks', () => {
  it('reads them from the top-level copy of a scan still in memory', () => {
    const fresh = {
      privacy_compliance: { governance_checks: checks },
      report_view_model: { raw: { privacy_compliance: { governance_checks: checks } } },
    };
    expect(governanceTitles(fresh)).toEqual(['Sensitive data access capabilities']);
  });

  it('reads them from the stored copy once the report is read back from the database', () => {
    const stored = {
      privacy_compliance: {},
      report_view_model: { raw: { privacy_compliance: { governance_checks: checks } } },
    };
    expect(governanceTitles(stored)).toEqual(['Sensitive data access capabilities']);
  });

  it('shows none when neither copy holds checks', () => {
    expect(governanceTitles({ privacy_compliance: {} })).toEqual([]);
  });
});
