import React from 'react';
import { ChevronRight, Lock, Landmark, Shield } from 'lucide-react';
import { buildReportLead } from '../../utils/reportLead';
import './ReportLead.scss';

const ICONS = { security: Shield, privacy: Lock, governance: Landmark };

/**
 * The verdict-led top of a report: the three assessments (one tile per
 * dimension, level and coverage), a coverage note when part of the package
 * was not analyzed, and for older reports a rescan notice with the reasons
 * recorded at the time. It never reads the numeric score.
 *
 * `showVerdict` renders the verdict and the deciding row's sentence too; the
 * report page shows those in its hero instead.
 */
export default function ReportLead({ raw, onOpenLayer, showVerdict = true }) {
  const lead = buildReportLead(raw);
  return (
    <section className={`report-lead report-lead--${lead.state}`} id="layers" aria-label="Verdict and assessments">
      {showVerdict && <p className="report-lead__verdict">{lead.verdictLabel}</p>}
      {showVerdict && lead.sentence && <p className="report-lead__sentence">{lead.sentence}</p>}
      {showVerdict && lead.scopeNote && <p className="report-lead__scope">{lead.scopeNote}</p>}
      {lead.notice && (
        <div className="report-lead__notice" role="note">
          <p>{lead.notice}</p>
          {lead.reasons.length > 0 && (
            <>
              <p className="report-lead__reasons-title">Reasons recorded with this report</p>
              <ul className="report-lead__reasons">
                {lead.reasons.map((r) => <li key={r}>{r}</li>)}
              </ul>
            </>
          )}
        </div>
      )}
      {lead.coverageNote && <p className="report-lead__coverage" role="note">{lead.coverageNote}</p>}
      {lead.tiles.length > 0 && (
        <ul className="report-lead__tiles" aria-label="Assessments">
          {lead.tiles.map((t) => {
            const Icon = ICONS[t.dimension];
            const body = (
              <>
                <span className="report-lead__tile-title"><Icon size={16} aria-hidden="true" /> {t.title}</span>
                <span className={`report-lead__tile-level level-${t.level ?? 'unassessed'}`}>{t.levelLabel}</span>
                {t.coverageLabel && (
                  <span className={`report-lead__tile-coverage coverage-${t.coverage}`}>{t.coverageLabel}</span>
                )}
                {t.topFindings.length > 0 && (
                  <span className="report-lead__tile-findings">{t.topFindings.join(' · ')}</span>
                )}
                {onOpenLayer && (
                  <span className="report-lead__tile-link">View details <ChevronRight size={14} aria-hidden="true" /></span>
                )}
              </>
            );
            return (
              <li key={t.dimension} className={`report-lead__tile level-${t.level ?? 'unassessed'}`}>
                {onOpenLayer ? (
                  <button type="button" className="report-lead__tile-button" onClick={() => onOpenLayer(t.dimension)}>
                    {body}
                  </button>
                ) : body}
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
