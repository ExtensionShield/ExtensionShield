/** Display the decision already made by the API (ADR 0001). */

type RecordValue = Record<string, unknown>;
type Verdict = 'ALLOW' | 'BLOCK' | 'NEEDS_REVIEW';
type Decision = {
  verdict: Verdict;
  authority: string | null;
  reasons: string[];
  source: RecordValue;
};

function record(value: unknown): RecordValue {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? value as RecordValue
    : {};
}

export function decisionText(value: unknown): string | null {
  return typeof value === 'string' && value.trim() ? value.trim() : null;
}

/**
 * SAST coverage status as the API states it (`code_coverage.status`): complete,
 * partial, not_analyzed, no_code, failed, outdated or not_recorded.
 *
 * The API decides whether coverage recorded by a saved scan still counts; the
 * inventory version it requires is not known here. A response without that
 * statement cannot show a recorded "complete" as complete, so it reads as
 * outdated.
 */
export function readCoverageStatus(raw: unknown, sast: unknown): string | null {
  const stated = decisionText(record(record(raw).code_coverage).status);
  if (stated) return stated;
  const recorded = decisionText(record(sast).coverage_state);
  return recorded === 'complete' ? 'outdated' : recorded;
}

/**
 * Coverage reasons, as the API words them (scoring/coverage.py and the replay of
 * saved reports). A reason that starts with one of these says what could not be
 * analyzed; it is not a finding about the extension.
 */
const COVERAGE_REASON_PREFIXES = [
  'SAST ',
  'Limited threat coverage',
  'Analysis coverage was limited',
  'Insufficient analysis coverage',
  'Saved independent analysis could not be verified',
];

/** The retired score wording for missing SAST coverage, and what replaces it. */
const CAPPED_REASON = 'SAST coverage missing; score capped at 80';
const NOT_ANALYZED_REASON = 'SAST coverage missing; code was not analyzed';

/** A reason as it is shown: the retired score wording is never displayed. */
export function displayReason(reason: string): string {
  return reason === CAPPED_REASON ? NOT_ANALYZED_REASON : reason;
}

export function isCoverageReason(reason: string): boolean {
  return COVERAGE_REASON_PREFIXES.some((prefix) => reason.startsWith(prefix));
}

function texts(value: unknown): string[] {
  return Array.isArray(value) ? value.flatMap((item) => {
    const text = decisionText(item);
    return text ? [text] : [];
  }) : [];
}

function sources(raw: unknown) {
  const payload = record(raw);
  const summary = record(payload.summary);
  const bundles = [record(payload.governance_bundle), record(summary.governance_bundle)];
  return {
    payload,
    summary,
    bundles,
    decisions: bundles.map((bundle) => record(bundle.decision)),
    // Only the verdict copies of `scoring_v2` are read: decision, reasons and
    // decision_authority. Its other fields are not served (7.7).
    scoring: [payload, ...bundles, summary].map((source) => record(source.scoring_v2)),
  };
}

function isScoped(records: RecordValue[]): boolean {
  return records.some((source) =>
    ['authority', 'final_authority', 'decision_authority'].some((key) => {
      const authority = decisionText(source[key])?.toLowerCase();
      return authority === 'org_block' || authority === 'org_allow_exception';
    })
  );
}

function select(
  source: RecordValue, field: string, authorityValue: unknown, reasons: unknown
): Decision | null {
  const verdict = decisionText(source[field])?.toUpperCase();
  const authority = decisionText(authorityValue);
  if (verdict !== 'ALLOW' && verdict !== 'BLOCK' && verdict !== 'NEEDS_REVIEW') return null;
  if (isScoped([{ authority }])) return null;
  return { verdict, authority, reasons: texts(reasons).map(displayReason), source };
}

export function readScanDecision(raw: unknown): Decision | null {
  const { payload, summary, decisions, scoring } = sources(raw);
  if (isScoped([payload, summary, ...decisions, ...scoring])) return null;

  for (const decision of decisions) {
    const selected = select(decision, 'final_verdict', decision.final_authority, decision.final_reasons);
    if (selected) return selected;
  }
  for (const source of [payload, summary]) {
    for (const field of ['final_verdict', 'governance_verdict']) {
      const selected = select(source, field, source.final_authority, source.final_reasons);
      if (selected) return selected;
    }
  }
  for (const source of scoring) {
    const selected = select(source, 'decision', source.decision_authority, source.reasons);
    if (selected) return selected;
  }
  return select(payload, 'decision_v2', payload.decision_authority, payload.decision_reasons_v2);
}

export function readScanLimitations(raw: unknown) {
  const { payload, summary, bundles, decisions, scoring } = sources(raw);
  if (isScoped([payload, summary, ...decisions, ...scoring])) {
    return { scoped: true, incomplete: true, insufficient: false, coverageLimited: false, sastRan: false, reasons: [] as string[] };
  }
  const sast = [payload.sast_results, ...bundles.map((bundle) => record(bundle.signal_pack).sast)].map(record);
  const sastRan = !sast.some((report) => report.scan_error)
    && sast.some((report) => Number(report.files_scanned ?? report.filesScanned) > 0
      || Object.keys(record(report.sast_findings ?? report.sastFindings)).length > 0);
  // Coverage the decision table recorded, per dimension.
  const assessments = [record(payload.decision_table).assessments, ...decisions.map((decision) => decision.assessments)]
    .flatMap((list) => (Array.isArray(list) ? list.map(record) : []));
  // Coverage reasons among the served reasons, in the order the API gave them.
  const served = [
    ...decisions.flatMap((decision) => texts(decision.final_reasons)),
    ...texts(payload.final_reasons),
    ...scoring.flatMap((source) => texts(source.reasons)),
  ].filter(isCoverageReason);
  return {
    scoped: false,
    sastRan,
    incomplete: decisions.some((decision) => decision.replay_status === 'incomplete'),
    insufficient: [payload, summary, ...decisions].some((source) => source.insufficient_data === true),
    coverageLimited: assessments.some((assessment) => assessment.coverage === 'partial' || assessment.coverage === 'none'),
    reasons: [...new Set([
      ...assessments.flatMap((assessment) => texts(assessment.missing)),
      ...served,
    ].map(displayReason))],
  };
}
