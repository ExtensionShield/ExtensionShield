/**
 * Per-dimension signals for list rows and the section popup, from the served
 * assessments (phase 6, D5). Never from a score.
 *
 * The API serves `assessments` on a row only when the decision table decided
 * its public verdict (not an organization's own decision). Without them a row
 * shows "Unavailable": nothing is filled in from the layer scores.
 */
// Same values as signalMapper's SIGNAL_LEVELS (kept here to avoid an import cycle).
const SIGNAL_LEVELS = { OK: 'ok', WARN: 'warn', HIGH: 'high', UNKNOWN: 'unknown' };

const DIMENSIONS = ['security', 'privacy', 'governance'];
const LEVELS = ['none', 'note', 'concern', 'violation'];
const COVERAGES = ['complete', 'partial', 'none'];

const isRecord = (value) => value !== null && typeof value === 'object' && !Array.isArray(value);

/** The row's served assessments by dimension, or null unless all three are valid. */
export function readServedAssessments(row) {
  const list = isRecord(row) && Array.isArray(row.assessments) ? row.assessments : null;
  if (!list) return null;
  const out = {};
  for (const a of list) {
    if (
      !isRecord(a) ||
      !DIMENSIONS.includes(a.dimension) ||
      !LEVELS.includes(a.level) ||
      !COVERAGES.includes(a.coverage) ||
      a.dimension in out
    ) {
      return null;
    }
    out[a.dimension] = { level: a.level, coverage: a.coverage };
  }
  return DIMENSIONS.every((d) => d in out) ? out : null;
}

/**
 * One dimension as a chip: a colour level and a short label. "Nothing found"
 * is claimed only for a fully analyzed dimension.
 */
export function assessmentSignal(assessment) {
  if (!assessment) {
    return { level: SIGNAL_LEVELS.UNKNOWN, label: 'Unavailable', source: 'assessment' };
  }
  const { level, coverage } = assessment;
  if (level === 'none') {
    if (coverage === 'complete') return { level: SIGNAL_LEVELS.OK, label: 'Nothing found', source: 'assessment' };
    if (coverage === 'partial') return { level: SIGNAL_LEVELS.UNKNOWN, label: 'Partly analyzed', source: 'assessment' };
    return { level: SIGNAL_LEVELS.UNKNOWN, label: 'Not analyzed', source: 'assessment' };
  }
  if (level === 'note') return { level: SIGNAL_LEVELS.OK, label: 'Note', source: 'assessment' };
  if (level === 'concern') return { level: SIGNAL_LEVELS.WARN, label: 'Concern', source: 'assessment' };
  return { level: SIGNAL_LEVELS.HIGH, label: 'Violation', source: 'assessment' };
}

/** The three signals for a row, plus the older aliases some views still read. */
export function assessmentSignals(row) {
  const served = readServedAssessments(row);
  const security = assessmentSignal(served?.security);
  const privacy = assessmentSignal(served?.privacy);
  const governance = assessmentSignal(served?.governance);
  return {
    security_signal: security,
    privacy_signal: privacy,
    governance_signal: governance,
    code_signal: security,
    perms_signal: privacy,
    intel_signal: governance,
  };
}

const VERDICT_RANK = { ALLOW: 0, NEEDS_REVIEW: 1, BLOCK: 2 };

/** Sort key for the Risk column: the verdict, never the score. Unrated sorts first. */
export function verdictRank(verdict) {
  return verdict in VERDICT_RANK ? VERDICT_RANK[verdict] : -1;
}
