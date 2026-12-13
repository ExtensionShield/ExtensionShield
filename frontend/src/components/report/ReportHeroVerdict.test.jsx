import React from 'react';
import { describe, expect, it } from 'vitest';
import { render, screen, within } from '@testing-library/react';
import fixtures from '../../../../tests/fixtures/consumer_verdicts.json';
import ReportHeroVerdict from './ReportHeroVerdict';
import ReportLead from './ReportLead';
import { normalizeScanResult } from '../../utils/normalizeScanResult';
import { VERDICT_LABEL } from '../../utils/reportLead';

const fixture = (id) => fixtures.find((f) => f.id === id);

/** Render the report header and the assessments for one API payload. */
function renderReport(payload) {
  const view = render(
    <>
      <header data-testid="hero"><ReportHeroVerdict raw={payload} /></header>
      <ReportLead raw={payload} showVerdict={false} />
    </>,
  );
  const hero = within(screen.getByTestId('hero'));
  return {
    ...view,
    mark: screen.getByTestId('report-verdict-mark').textContent,
    headline: hero.getByRole('heading', { level: 2 }).textContent,
  };
}

/** The verdict the rest of the page shows, from the shared normalizer. */
function pageVerdict(payload) {
  const decision = normalizeScanResult(payload).scores.decision;
  return decision === 'WARN' ? 'NEEDS_REVIEW' : decision;
}

describe('report header: badge and headline share the public verdict', () => {
  it('stale_flat_allow: the governance decision outranks stale ALLOW aliases', () => {
    const { payload, expected } = fixture('stale_flat_allow');
    const { mark, headline } = renderReport(payload);

    expect(expected.verdict).toBe('BLOCK');
    expect(pageVerdict(payload)).toBe('BLOCK');
    expect(mark).toBe(VERDICT_LABEL.BLOCK);
    expect(headline).toBe('This older report recorded a finding that blocks this extension.');
    expect(screen.queryByText(VERDICT_LABEL.ALLOW)).toBeNull();
    // The reasons shown are the governance decision's, never the stale alias's.
    expect(screen.getByText('Hard security/privacy gate triggered')).toBeTruthy();
    expect(screen.queryByText('Stale alias')).toBeNull();
    expect(screen.queryByText('Stale scoring reason')).toBeNull();
  });

  it('legacy_summary_alias: a verdict recorded only in the summary still leads the report', () => {
    const { payload, expected } = fixture('legacy_summary_alias');
    const { mark, headline } = renderReport(payload);

    expect(expected.verdict).toBe('NEEDS_REVIEW');
    expect(pageVerdict(payload)).toBe('NEEDS_REVIEW');
    expect(mark).toBe(VERDICT_LABEL.NEEDS_REVIEW);
    expect(headline).toBe('This older report recorded findings that need a human review.');
    expect(screen.getByText('Legacy review reason')).toBeTruthy();
    expect(screen.getAllByText('Assessments unavailable')).toHaveLength(3);
  });

  it('unprojected_org_record: an organization-scoped record shows no public verdict', () => {
    const { payload, expected } = fixture('unprojected_org_record');
    const { mark, headline, container } = renderReport(payload);

    expect(expected.verdict).toBeNull();
    expect(pageVerdict(payload)).toBeNull();
    expect(mark).toBe('No verdict');
    expect(headline).toBe('Decision unavailable.');
    expect(screen.queryByText(VERDICT_LABEL.ALLOW)).toBeNull();
    expect(container.textContent).not.toMatch(/Synthetic private organization reason/);
    expect(container.textContent).not.toMatch(/exception/i);
  });

  it.each(fixtures)('$id: the badge and the page show the same verdict', ({ payload }) => {
    const { mark, unmount } = renderReport(payload);
    const verdict = pageVerdict(payload);
    expect(mark).toBe(verdict ? VERDICT_LABEL[verdict] : 'No verdict');
    unmount();
  });
});
