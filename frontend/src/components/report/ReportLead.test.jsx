import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/react';
import ReportLead from './ReportLead';
import { ASSESSMENTS_UNAVAILABLE } from '../../utils/reportLead';

const current = {
  final_verdict: 'NEEDS_REVIEW',
  overall_security_score: 83,
  code_coverage: { status: 'partial', code_files: 40, unanalyzed_files: 3 },
  decision_table: {
    verdict: 'NEEDS_REVIEW',
    deciding_row: 'R4',
    authoritative: true,
    assessments: [
      { dimension: 'security', level: 'concern', coverage: 'partial', deciding: ['x'] },
      { dimension: 'privacy', level: 'none', coverage: 'partial' },
      { dimension: 'governance', level: 'note', coverage: 'complete' },
    ],
    findings: [{ id: 'a', claim: 'network_send', dimension: 'security', level: 'concern' }],
  },
};

describe('ReportLead', () => {
  it('shows the three assessments, their coverage and the coverage gap, with no number', () => {
    const onOpenLayer = vi.fn();
    render(<ReportLead raw={current} onOpenLayer={onOpenLayer} showVerdict={false} />);
    expect(screen.getByText('Concern')).toBeTruthy();
    expect(screen.getAllByText('Partly analyzed')).toHaveLength(2);
    expect(screen.getByText(/3 of 40 code files were not analyzed/)).toBeTruthy();
    expect(screen.queryByText(/83/)).toBeNull();
    fireEvent.click(screen.getByText('Security').closest('button'));
    expect(onOpenLayer).toHaveBeenCalledWith('security');
  });

  it('shows an older report as not assessed, with its recorded reasons', () => {
    render(<ReportLead raw={{ final_verdict: 'BLOCK', final_reasons: ['Credential capture pattern'], overall_security_score: 20 }} />);
    expect(screen.getByText('Blocked')).toBeTruthy();
    expect(screen.getAllByText(ASSESSMENTS_UNAVAILABLE)).toHaveLength(3);
    expect(screen.getAllByText('Credential capture pattern').length).toBeGreaterThan(0);
    expect(screen.getByText(/A fresh scan can provide the current assessments/)).toBeTruthy();
    expect(screen.queryByText(/20/)).toBeNull();
  });

  it('regression: renders Assessments unavailable for a practice record that matches the verdict', () => {
    const practice = { ...current, decision_table: { ...current.decision_table, authoritative: false } };
    render(<ReportLead raw={practice} showVerdict={false} />);
    expect(screen.getAllByText(ASSESSMENTS_UNAVAILABLE)).toHaveLength(3);
    expect(screen.queryByText('Concern')).toBeNull();
  });
});
