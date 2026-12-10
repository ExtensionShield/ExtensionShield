import React from 'react';
import { DECISION_TABLE_VIEW } from '../../utils/featureFlags';
import {
  BASIS_LABEL,
  COVERAGE_LABEL,
  LEVEL_LABEL,
  readDecisionTable,
} from '../../utils/decisionTable';

const DIMENSION_LABEL = { security: 'Security', privacy: 'Privacy', governance: 'Governance' };

/**
 * The evidence-graded decision for a scan (ADR 0006): one level and one
 * coverage state per dimension, then the findings behind them.
 *
 * Rendered when the response carries a usable record that decides the verdict,
 * or, as a preview, when the display switch is on. A preview record is not the
 * verdict, and the heading says so.
 */
export default function DecisionTablePreview({ raw, enabled = DECISION_TABLE_VIEW }) {
  const table = readDecisionTable(raw);
  if (!table) return null;
  // Once the record decides the verdict it is always shown; the display switch
  // only governs the preview of a record that does not decide.
  if (!enabled && !table.authoritative) return null;
  const shown = table.findings.filter((f) => f.level === 'violation' || f.level === 'concern');
  const notes = table.findings.length - shown.length;
  return (
    <details className="decision-table-preview">
      <summary>
        {table.authoritative ? 'Evidence behind this verdict' : 'Evidence-graded view (preview)'}
      </summary>
      {!table.authoritative && (
        <p>This preview does not decide the verdict shown above.</p>
      )}
      <ul aria-label="Assessments">
        {table.assessments.map((a) => (
          <li key={a.dimension}>
            {DIMENSION_LABEL[a.dimension]}: {LEVEL_LABEL[a.level]}. {COVERAGE_LABEL[a.coverage]}.
          </li>
        ))}
      </ul>
      {shown.length > 0 && (
        <ul aria-label="Findings">
          {shown.map((f) => (
            <li key={f.id}>
              {LEVEL_LABEL[f.level]}: {f.label}
              {f.basis && BASIS_LABEL[f.basis] ? ` (${BASIS_LABEL[f.basis]})` : ''}
              {f.examples.length > 0 && <span> {f.examples.join(', ')}</span>}
            </li>
          ))}
        </ul>
      )}
      {notes > 0 && <p>{notes} lower-level {notes === 1 ? 'note' : 'notes'} not listed.</p>}
      {table.policyVersion && <p>Policy version {table.policyVersion}</p>}
    </details>
  );
}
