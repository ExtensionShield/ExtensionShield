import React from 'react';
import { buildReportLead } from '../../utils/reportLead';
import { resolveVerdictDisplay } from '../../utils/reportDisplay';

/**
 * The report header's verdict mark and headline. Both come from one public
 * verdict (buildReportLead, which reads it with readScanDecision), so the badge
 * and the sentence beside it can never disagree. With no public verdict the mark
 * reads "No verdict" and the headline says the decision is unavailable.
 */
export default function ReportHeroVerdict({ raw, children }) {
  const lead = buildReportLead(raw);
  const display = resolveVerdictDisplay(lead.verdict);
  return (
    <>
      <div className="report-hero-verdict">
        <span
          className={`report-verdict-mark verdict-${String(lead.verdict || 'none').toLowerCase()}`}
          data-testid="report-verdict-mark"
        >
          {lead.verdictLabel}
        </span>
      </div>

      <div className="report-hero-copy">
        {/* One prominent verdict (the mark) and one specific reason. */}
        <h2 className="report-hero-headline">{lead.reason || display.headline}</h2>
        {lead.scopeNote && <p className="report-hero-body">{lead.scopeNote}</p>}
        {children}
      </div>
    </>
  );
}
