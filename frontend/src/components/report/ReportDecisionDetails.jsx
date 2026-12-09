import React from 'react';
import { resolveCoverage } from '../../utils/normalizeScanResult';
import { resolveDecisionAuthorityDisplay, isTableDecision, SCORE_INDEX_NOTE } from '../../utils/reportDisplay';
import { readScanLimitations } from '../../utils/scanDecision';
import DecisionTablePreview from './DecisionTablePreview';

export default function ReportDecisionDetails({ scores, raw }) {
  const coverage = resolveCoverage(raw);
  const limitations = readScanLimitations(raw);
  const authority = resolveDecisionAuthorityDisplay(scores?.decisionAuthority);
  const notes = [...new Set([
    ...(scores?.reasons ?? []),
    ...limitations.reasons,
    ...(limitations.incomplete ? ['Stored decision evidence is incomplete.'] : []),
  ])];
  const scannedVersion = raw?.manifest?.version;
  const listedVersion = raw?.metadata?.version;
  const differentBuild = scannedVersion && listedVersion && scannedVersion !== listedVersion;
  return (
    <>
      {isTableDecision(scores?.decisionAuthority) && <p className="score-index-note">{SCORE_INDEX_NOTE}</p>}
      {coverage.level !== 'full' && <p>{coverage.label}</p>}
      {differentBuild && (
        <p>Store listing is version {listedVersion}. The verdict applies to version {scannedVersion}.</p>
      )}
      {(authority || notes.length > 0) && (
        <details>
          <summary>Decision details</summary>
          {authority && <p>Decision basis: {authority.fallbackLabel}</p>}
          {notes.length > 0 && <ul>{notes.map((reason) => <li key={reason}>{reason}</li>)}</ul>}
        </details>
      )}
      <DecisionTablePreview raw={raw} />
    </>
  );
}
