import React from 'react';
import { buildReportLead } from '../../utils/reportLead';

/**
 * Phase 6 proposal: the top of a report, led by the verdict and the three
 * assessments. Not wired into a page yet; see
 * docs/scoring/phase-6-report-lead.md for where it goes.
 */
export default function ReportLead({ raw }) {
  const lead = buildReportLead(raw);
  return (
    <section className={`report-lead report-lead--${lead.state}`} aria-label="Verdict and assessments">
      <p className="report-lead__verdict">{lead.verdictLabel}</p>
      {lead.sentence && <p className="report-lead__sentence">{lead.sentence}</p>}
      {lead.scopeNote && <p className="report-lead__scope">{lead.scopeNote}</p>}
      {lead.notice && <p className="report-lead__notice" role="note">{lead.notice}</p>}
      {lead.reasons.length > 0 && (
        <ul className="report-lead__reasons" aria-label="Recorded reasons">
          {lead.reasons.map((r) => <li key={r}>{r}</li>)}
        </ul>
      )}
      {lead.tiles.length > 0 && (
        <ul className="report-lead__tiles" aria-label="Assessments">
          {lead.tiles.map((t) => (
            <li key={t.dimension} className={`report-lead__tile level-${t.level ?? 'unassessed'}`}>
              <span className="report-lead__tile-title">{t.title}</span>
              <span className="report-lead__tile-level">{t.levelLabel}</span>
              {t.coverageLabel && <span className="report-lead__tile-coverage">{t.coverageLabel}</span>}
              {t.topFindings.length > 0 && (
                <span className="report-lead__tile-findings">{t.topFindings.join(', ')}</span>
              )}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
