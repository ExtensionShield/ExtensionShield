/**
 * What the top of a report shows: the served verdict, one
 * plain-language sentence, and one tile per dimension. It never reads the
 * numeric score.
 *
 * The verdict is always final_verdict, the served decision. Three states:
 * - "assessed": the response carries the table's deciding record and it agrees
 *   with final_verdict, so its assessments are shown.
 * - "assessments_unavailable": final_verdict but no usable assessments, as for
 *   older reports. The tiles say the assessments are unavailable; nothing is
 *   filled in from the layer scores.
 * - "unavailable": no final_verdict.
 */
import {
  LEVEL_LABEL,
  COVERAGE_LABEL,
  readDecisionTable,
  type Coverage,
  type DecisionAssessment,
  type Dimension,
  type Level,
  type Verdict,
} from './decisionTable';
import { readScanDecision } from './scanDecision';

type Rec = Record<string, unknown>;

const DIMENSIONS: Dimension[] = ['security', 'privacy', 'governance'];
const DIMENSION_LABEL: Record<Dimension, string> = { security: 'Security', privacy: 'Privacy', governance: 'Governance' };

const VERDICT_LABEL: Record<Verdict, string> = { ALLOW: 'Allowed', NEEDS_REVIEW: 'Needs review', BLOCK: 'Blocked' };

export const ROW_SENTENCE = {
  R1: 'Your organization blocks this extension.',
  R2: 'Your organization allows this extension as an exception.',
  R3: 'A finding blocks this extension on its own.',
  R4: 'Some findings need a human review before you install.',
  R5: 'This scan couldn’t confirm full coverage, so it needs review.',
  R6: 'Nothing that needs review was found in the checks performed.',
};

/** ROW_SENTENCE looked up by any row id, as the record carries it. */
const ROW_SENTENCE_BY_ID: Readonly<Record<string, string | undefined>> = ROW_SENTENCE;

const NO_FINDINGS_PARTIAL = 'No findings in analyzed files';
const NOT_ANALYZED = 'Not analyzed';

interface TileText {
  levelLabel: string;
  tone: Level | 'neutral';
  coverageLabel: string | null;
}

/**
 * What a tile says. "Nothing found" is only claimed for a fully analyzed
 * dimension: partly analyzed reads "No findings in analyzed files" and absent
 * coverage reads "Not analyzed", both in neutral styling.
 */
function tileLabel(level: Level, coverage: Coverage): TileText {
  if (level === 'none' && coverage === 'partial') {
    return { levelLabel: NO_FINDINGS_PARTIAL, tone: 'neutral', coverageLabel: COVERAGE_LABEL.partial };
  }
  if (level === 'none' && coverage === 'none') {
    return { levelLabel: NOT_ANALYZED, tone: 'neutral', coverageLabel: null };
  }
  return { levelLabel: LEVEL_LABEL[level], tone: level, coverageLabel: COVERAGE_LABEL[coverage] };
}

/**
 * Plain-language header lines for older reports, which have no deciding row.
 * The exact recorded wording stays in Decision details and the reasons list.
 */
const OLDER_SENTENCE: Partial<Record<Verdict, string>> = {
  BLOCK: 'This older report recorded a finding that blocks this extension.',
  NEEDS_REVIEW: 'This older report recorded findings that need a human review.',
};

export const ASSESSMENTS_UNAVAILABLE = 'Assessments unavailable';

/**
 * The level that sets the verdict in each row. Every assessment lists the
 * findings behind its own level, also at Note, so that list says nothing about
 * the verdict. No single check decides a coverage gap (R5) or an Allow (R6).
 */
const DECIDING_LEVEL: Readonly<Record<string, Level | undefined>> = { R3: 'violation', R4: 'concern' };

const RANK: Record<Level, number> = { violation: 3, concern: 2, note: 1, none: 0 };

/**
 * One plain sentence when any dimension was not fully analyzed. Counts come
 * from the served code coverage record; otherwise the assessment's own reason.
 */
function coverageNote(
  raw: unknown,
  assessments: ReadonlyArray<Pick<DecisionAssessment, 'coverage' | 'missing'>>,
): string | null {
  const gaps = assessments.filter((a) => a.coverage !== 'complete');
  if (gaps.length === 0) return null;
  const served = raw != null ? (raw as Rec).code_coverage : undefined;
  const cc: Rec = served && typeof served === 'object' ? served as Rec : {};
  const integer = (v: unknown): number | null => (typeof v === 'number' && Number.isInteger(v) ? v : null);
  const total = integer(cc.code_files);
  const missing = integer(cc.unanalyzed_files);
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
function recordedReasons(decision: { reasons: string[] }): string[] {
  return decision.reasons.slice(0, 3);
}

interface ReportLeadTile {
  dimension: Dimension;
  title: string;
  level: Level | null;
  coverage: Coverage | null;
  levelLabel: string;
  tone: Level | 'neutral';
  coverageLabel: string | null;
  topFindings: string[];
  /** Whether this check set the verdict, by the row that decided it. */
  deciding: boolean;
}

export interface ReportLead {
  state: 'assessed' | 'assessments_unavailable' | 'unavailable';
  verdict: Verdict | null;
  verdictLabel: string;
  row: string | null;
  sentence: string | null;
  reason: string | null;
  scopeNote: string | null;
  reasons: string[];
  coverageNote: string | null;
  tiles: ReportLeadTile[];
}

/**
 * The report lead: the public verdict, its plain-language reason and the three
 * assessments. The verdict is the one every other part of the report shows:
 * readScanDecision() takes it from the governance decision first, then the
 * top-level and summary fields, then the score record, and withholds it when
 * an organization's policy decided (an organization-scoped record is never
 * public). The badge, the headline and the tiles all read it from here.
 */
export function buildReportLead(raw: unknown): ReportLead {
  const decision = readScanDecision(raw);
  const verdict = decision?.verdict ?? null;
  if (!decision || !verdict) {
    return { state: 'unavailable', verdict: null, verdictLabel: 'No verdict', row: null, sentence: null, reason: null, scopeNote: null, reasons: [], coverageNote: null, tiles: [] };
  }
  const table = readDecisionTable(raw);
  // Assessments are shown only from a deciding record that agrees with the served decision.
  if (table && table.authoritative && table.verdict === verdict) {
    const rowSentence = ROW_SENTENCE_BY_ID[String(table.decidingRow)] ?? null;
    return {
      state: 'assessed',
      verdict,
      verdictLabel: VERDICT_LABEL[verdict],
      row: table.decidingRow,
      sentence: rowSentence,
      reason: rowSentence,
      scopeNote: verdict === 'ALLOW' ? 'Allowed covers only the checks performed.' : null,
      reasons: [],
      coverageNote: coverageNote(raw, table.assessments),
      tiles: table.assessments.map((a) => {
        // Two rules on the same fact share a title: name it once.
        const top = [
          ...new Set(
            table.findings
              .filter((f) => f.dimension === a.dimension && RANK[f.level] >= RANK.concern)
              .map((f) => f.label)
          ),
        ].slice(0, 2);
        return {
          dimension: a.dimension,
          title: DIMENSION_LABEL[a.dimension],
          level: a.level,
          coverage: a.coverage,
          ...tileLabel(a.level, a.coverage),
          topFindings: top,
          deciding: a.level === DECIDING_LEVEL[String(table.decidingRow)],
        };
      }),
    };
  }
  return {
    state: 'assessments_unavailable',
    verdict,
    verdictLabel: VERDICT_LABEL[verdict],
    row: null,
    sentence: null,
    reason: OLDER_SENTENCE[verdict] ?? null,
    scopeNote: null,
    reasons: recordedReasons(decision),
    coverageNote: null,
    tiles: DIMENSIONS.map((d) => ({
      dimension: d,
      title: DIMENSION_LABEL[d],
      level: null,
      levelLabel: ASSESSMENTS_UNAVAILABLE,
      tone: 'neutral',
      coverage: null,
      coverageLabel: null,
      topFindings: [],
      deciding: false,
    })),
  };
}
