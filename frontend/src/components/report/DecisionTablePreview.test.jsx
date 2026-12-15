import React from 'react';
import { describe, it, expect } from 'vitest';
import { render, screen } from '@testing-library/react';
import DecisionTablePreview from './DecisionTablePreview';
import EvidenceTechnicalDetails from './EvidenceTechnicalDetails';
import ReportDecisionDetails from './ReportDecisionDetails';
import { record } from '../../utils/__fixtures__/decisionTableRecord';

describe('DecisionTablePreview', () => {
  it('renders nothing while the switch is off, which is the default', () => {
    const { container } = render(<DecisionTablePreview raw={{ decision_table: record() }} />);
    expect(container.firstChild).toBeNull();
  });

  it('leaves the report details unchanged while the switch is off', () => {
    const { container: without } = render(<ReportDecisionDetails scores={{}} raw={{}} />);
    const { container: withRecord } = render(
      <ReportDecisionDetails scores={{}} raw={{ decision_table: record() }} />
    );
    expect(withRecord.innerHTML).toBe(without.innerHTML);
  });

  it('renders nothing when the response has no record', () => {
    const { container } = render(<DecisionTablePreview raw={{}} enabled />);
    expect(container.firstChild).toBeNull();
  });

  it('shows each dimension with its level and coverage kept apart', () => {
    render(<DecisionTablePreview raw={{ decision_table: record() }} enabled />);
    expect(screen.getByText('Security: Nothing found. Fully analyzed.')).toBeInTheDocument();
    expect(screen.getByText('Privacy: Concern. Partly analyzed.')).toBeInTheDocument();
    expect(screen.getByText('Governance: Note. Fully analyzed.')).toBeInTheDocument();
  });

  it('says a preview does not decide the verdict', () => {
    render(<DecisionTablePreview raw={{ decision_table: record() }} enabled />);
    expect(screen.getByText('Evidence-graded view (preview)')).toBeInTheDocument();
    expect(screen.getByText('This preview does not decide the verdict shown above.')).toBeInTheDocument();
  });

  it('lists concerns with their evidence basis and counts the notes', () => {
    render(<DecisionTablePreview raw={{ decision_table: record() }} enabled />);
    expect(screen.getByText(/Concern: Sends data to external servers \(Code pattern\)/)).toBeInTheDocument();
    expect(screen.getByText('background.js:10')).toBeInTheDocument();
    expect(screen.getByText('1 lower-level note not listed.')).toBeInTheDocument();
    expect(screen.queryByText(/Sensitive permission/)).toBeNull();
  });

  it('drops the preview wording once the record is authoritative', () => {
    render(<DecisionTablePreview raw={{ decision_table: record({ authoritative: true }) }} enabled />);
    expect(screen.getByText('Evidence behind this verdict')).toBeInTheDocument();
    expect(screen.queryByText(/does not decide the verdict/)).toBeNull();
  });
});

describe('DecisionTablePreview once the table decides', () => {
  it('shows an authoritative record even with the display switch off', () => {
    render(<DecisionTablePreview raw={{ decision_table: record({ authoritative: true }) }} />);
    expect(screen.getByText('Evidence behind this verdict')).toBeTruthy();
    expect(screen.queryByText('This preview does not decide the verdict shown above.')).toBeNull();
  });

  it('shows no 0-100 number in the report details or the technical details', () => {
    const { container: details } = render(<ReportDecisionDetails scores={{ decisionAuthority: 'table_concern' }} raw={{}} />);
    const { container: technical } = render(<EvidenceTechnicalDetails rawScanResult={{}} viewModel={null} />);
    for (const html of [details.textContent, technical.textContent]) {
      expect(html).not.toMatch(/of 100|\/100|risk index/i);
    }
  });
});
