/**
 * What the top of a report shows once the decision table decides (phase 6
 * proposal): the verdict, one sentence from the deciding row, and one tile per
 * dimension. It never reads the numeric score.
 *
 * Three states:
 * - "assessed": the response carries the table's authoritative record.
 * - "older_report": a verdict but no usable record, as for reports whose
 *   evidence cannot be replayed under the current version. The tiles say the
 *   dimension was not assessed in this report; nothing is filled in from the
 *   layer scores.
 * - "unavailable": no verdict at all.
 */
import { LEVEL_LABEL, COVERAGE_LABEL, readDecisionTable } from './decisionTable';
import { resolveScanVerdict } from './signalMapper';

export const DIMENSIONS = ['security', 'privacy', 'governance'];
export const DIMENSION_LABEL = { security: 'Security', privacy: 'Privacy', governance: 'Governance' };

export const VERDICT_LABEL = { ALLOW: 'Allowed', NEEDS_REVIEW: 'Needs review', BLOCK: 'Blocked' };

export const ROW_SENTENCE = {
  R1: 'Your organization blocks this extension.',
  R2: 'Your organization allows this extension as an exception.',
  R3: 'A finding blocks this extension on its own.',
  R4: 'Some findings need a human review before you install.',
  R5: 'Not every code file could be analyzed, so it needs a review.',
  R6: 'Nothing that needs review was found in the checks performed.',
};

export const OLDER_REPORT_NOTICE =
  'This report comes from an older scanner version. A fresh scan can provide the current assessments.';

export const NO_FINDINGS_PARTIAL = 'No findings in analyzed files';
export const NOT_ANALYZED = 'Not analyzed';

/**
 * What a tile says. "Nothing found" is only claimed for a fully analyzed
 * dimension: partly analyzed reads "No findings in analyzed files" and absent
 * coverage reads "Not analyzed", both in neutral styling.
 */
function tileLabel(level, coverage) {
  if (level === 'none' && coverage === 'partial') {
    return { levelLabel: NO_FINDINGS_PARTIAL, tone: 'neutral', coverageLabel: COVERAGE_LABEL.partial };
  }
  if (level === 'none' && coverage === 'none') {
    return { levelLabel: NOT_ANALYZED, tone: 'neutral', coverageLabel: null };
  }
  return { levelLabel: LEVEL_LABEL[level], tone: level, coverageLabel: COVERAGE_LABEL[coverage] };
}

/** The one specific reason for the header: the first recorded reason, else the deciding row's sentence. */
function headerReason(raw, fallback) {
  const fromTable = Array.isArray(raw?.decision_table?.reasons) ? raw.decision_table.reasons : [];
  const first = [...fromTable, ...recordedReasons(raw)].find((r) => typeof r === 'string' && r.trim());
  return first ?? fallback ?? null;
}

export const NOT_ASSESSED = 'Not assessed in this report';

const RANK = { violation: 3, concern: 2, note: 1, none: 0 };

/**
 * One plain sentence when any dimension was not fully analyzed. Counts come
 * from the served code coverage record; otherwise the assessment's own reason.
 */
export function coverageNote(raw, assessments) {
  const gaps = assessments.filter((a) => a.coverage !== 'complete');
  if (gaps.length === 0) return null;
  const cc = raw?.code_coverage && typeof raw.code_coverage === 'object' ? raw.code_coverage : {};
  const total = Number.isInteger(cc.code_files) ? cc.code_files : null;
  const missing = Number.isInteger(cc.unanalyzed_files) ? cc.unanalyzed_files : null;
  const tail = 'so this report cannot be Allowed until a scan analyzes all of it.';
  if (cc.current === false) {
    return 'Code coverage was recorded by an older version of the scanner, so this report cannot be Allowed until the extension is rescanned.';
  }
  if (cc.status === 'no_code' || total === 0) {
    return `The scanner found no code files it could analyze, ${tail}`;
  }
  if (total !== null && missing !== null && missing > 0) {
    return `${missing} of ${total} code ${total === 1 ? 'file was' : 'files were'} not analyzed, ${tail}`;
  }
  const reason = gaps.flatMap((a) => a.missing)[0];
  return reason ? `Analysis was incomplete (${reason}), ${tail}` : `Part of the package was not analyzed, ${tail}`;
}

/** The recorded reasons of an older report (text, never numbers), at most three. */
function recordedReasons(raw) {
  const list = Array.isArray(raw?.final_reasons) ? raw.final_reasons : Array.isArray(raw?.decision_reasons_v2) ? raw.decision_reasons_v2 : [];
  return list.filter((r) => typeof r === 'string' && r.trim()).slice(0, 3);
}

export function buildReportLead(raw) {
  const verdict = resolveScanVerdict(raw);
  const table = readDecisionTable(raw);
  if (table && table.authoritative) {
    return {
      state: 'assessed',
      verdict: table.verdict,
      verdictLabel: VERDICT_LABEL[table.verdict],
      row: table.decidingRow,
      sentence: ROW_SENTENCE[table.decidingRow] ?? null,
      reason: headerReason(raw, ROW_SENTENCE[table.decidingRow]),
      scopeNote: table.verdict === 'ALLOW' ? 'Allowed covers only the checks performed.' : null,
      notice: null,
      reasons: [],
      coverageNote: coverageNote(raw, table.assessments),
      tiles: table.assessments.map((a) => {
        const top = table.findings
          .filter((f) => f.dimension === a.dimension && RANK[f.level] >= RANK.concern)
          .slice(0, 2)
          .map((f) => f.label);
        return {
          dimension: a.dimension,
          title: DIMENSION_LABEL[a.dimension],
          level: a.level,
          coverage: a.coverage,
          ...tileLabel(a.level, a.coverage),
          topFindings: top,
          deciding: a.deciding.length > 0,
        };
      }),
    };
  }
  if (verdict) {
    return {
      state: 'older_report',
      verdict,
      verdictLabel: VERDICT_LABEL[verdict],
      row: null,
      sentence: null,
      reason: headerReason(raw, null),
      scopeNote: null,
      notice: OLDER_REPORT_NOTICE,
      reasons: recordedReasons(raw),
      coverageNote: null,
      tiles: DIMENSIONS.map((d) => ({
        dimension: d,
        title: DIMENSION_LABEL[d],
        level: null,
        levelLabel: NOT_ASSESSED,
        tone: 'neutral',
        coverage: null,
        coverageLabel: null,
        topFindings: [],
        deciding: false,
      })),
    };
  }
  return { state: 'unavailable', verdict: null, verdictLabel: 'Unrated', row: null, sentence: null, reason: null, scopeNote: null, notice: null, reasons: [], coverageNote: null, tiles: [] };
}
