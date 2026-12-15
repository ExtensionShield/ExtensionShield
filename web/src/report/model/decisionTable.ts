/**
 * Reads the decision table's record from a scan detail response (ADR 0006).
 *
 * The API serves it as `decision_table` on detail reads only. While
 * `authoritative` is false the record explains what the table would decide;
 * the verdict is still the one in `governance_bundle.decision`.
 */

const LEVELS = ["none", "note", "concern", "violation"] as const;
const DIMENSIONS = ["security", "privacy", "governance"] as const;
const VERDICTS = ["ALLOW", "NEEDS_REVIEW", "BLOCK"] as const;

export type Level = (typeof LEVELS)[number];
export type Dimension = (typeof DIMENSIONS)[number];
export type Verdict = (typeof VERDICTS)[number];

export const LEVEL_LABEL: Record<Level, string> = {
  none: "Nothing found",
  note: "Note",
  concern: "Concern",
  violation: "Violation",
};

export const COVERAGE_LABEL = {
  complete: "Fully analyzed",
  partial: "Partly analyzed",
  none: "Not analyzed",
};
export type Coverage = keyof typeof COVERAGE_LABEL;

export const BASIS_LABEL: Record<string, string> = {
  declared: "Declared by the extension or its listing",
  static_indicator: "Code pattern",
  static_flow: "Data flow in code",
  runtime_observed: "Observed while running",
  asserted: "Reported by a provider",
};

type Rec = Record<string, unknown>;

const FACT_SOURCES = ["manifest", "store listing", "policy rule"] as const;
type FactSource = (typeof FACT_SOURCES)[number];
export interface Fact {
  source: FactSource;
  item: string;
}

export interface DecisionAssessment {
  dimension: Dimension;
  level: Level;
  coverage: Coverage;
  missing: string[];
  deciding: string[];
}

export interface DecisionFinding {
  id: string;
  claim: string;
  label: string;
  dimension: Dimension | null;
  level: Level;
  basis: string | null;
  byGrant: boolean;
  examples: string[];
  facts: Fact[];
}

export interface DecisionTable {
  authoritative: boolean;
  verdict: Verdict;
  decidingRow: string | null;
  policyVersion: string | null;
  assessments: DecisionAssessment[];
  findings: DecisionFinding[];
}

const isRecord = (value: unknown): value is Rec =>
  value !== null && typeof value === "object" && !Array.isArray(value);
const text = (value: unknown): string | null =>
  typeof value === "string" && value.trim() ? value.trim() : null;
const texts = (value: unknown): string[] =>
  Array.isArray(value) ? value.map(text).filter((t): t is string => t !== null) : [];
const oneOf = <T extends string>(list: readonly T[], value: unknown): value is T =>
  (list as readonly unknown[]).includes(value);

/**
 * Titles for the decision table's claims (ADR 0006), in plain words. A policy
 * rule finding carries its own sentence in the record; a claim without either is
 * shown by its name.
 */
const CLAIM_TITLE: Record<string, string> = {
  network_send: "Sends data to external servers",
  network_code_pattern: "Code that can send network requests",
  network_permission: "Broad site or network access",
  undisclosed_data_exposure: "Can reach sensitive data and send it out",
  sensitive_common_capability: "Uses sensitive browser capabilities",
  sensitive_permission: "Requests a sensitive permission",
  restricted_permission: "Requests a restricted permission",
  key_capture: "Captures key presses",
  secret_read: "Reads credentials or secrets",
  secret_sent_out: "Sends credentials or secrets out",
  malicious_behavior_pattern: "Code pattern matching known malicious behavior",
  malicious_behavior_confirmed: "Known malicious behavior",
  "unclassified_code_finding.error": "Code analysis finding",
  "unclassified_code_finding.warning": "Code analysis note",
  no_privacy_policy: "No privacy policy",
};

/**
 * A finding's title: the rule's own sentence, the claim's plain title, or the
 * claim's name ("network_send" -> "Network send"). Never a raw rule id.
 */
export function claimLabel(claimId: unknown, title?: unknown): string {
  const stated = text(title);
  if (stated) return stated;
  const id = text(claimId) ?? "";
  if (id.startsWith("rulepack.")) return "A policy rule matched";
  const known = CLAIM_TITLE[id];
  if (known) return known;
  const words = id.replace(/[._]+/g, " ").trim();
  return words ? words.charAt(0).toUpperCase() + words.slice(1) : "Unnamed finding";
}

/** The facts a finding rests on: `{source, item}` pairs, unknown sources dropped. */
function readFacts(value: unknown): Fact[] {
  return (Array.isArray(value) ? value : []).flatMap((f): Fact[] => {
    if (!isRecord(f) || !oneOf(FACT_SOURCES, f.source)) return [];
    const item = text(f.item);
    return item ? [{ source: f.source, item }] : [];
  });
}

// Listing facts a gate records by the thing that is missing.
const MISSING_LISTING_ITEM: Record<string, string> = { "privacy policy": "no privacy policy link" };

/**
 * One line naming a finding's facts: "manifest: tabs, broad host access", or
 * what a policy rule matched. Null when the finding has none.
 */
export function factsLabel(facts: unknown): string | null {
  const groups = new Map<string, string[]>();
  for (const { source, item } of readFacts(facts)) {
    const shown = source === "store listing" ? MISSING_LISTING_ITEM[item] ?? item : item;
    groups.set(source, [...(groups.get(source) ?? []), shown]);
  }
  const parts = [...groups].map(([source, items]) =>
    source === "policy rule" ? items.join("; ") : `${source}: ${items.join(", ")}`
  );
  return parts.length ? parts.join("; ") : null;
}

/** The record in display form, or null when the response has no usable record. */
export function readDecisionTable(raw: unknown): DecisionTable | null {
  const record = isRecord(raw) ? raw.decision_table : null;
  if (!isRecord(record) || !oneOf(VERDICTS, record.verdict)) return null;

  const assessments = (Array.isArray(record.assessments) ? record.assessments : []).flatMap(
    (a): DecisionAssessment[] =>
      isRecord(a) &&
      oneOf(DIMENSIONS, a.dimension) &&
      oneOf(LEVELS, a.level) &&
      typeof a.coverage === "string" &&
      a.coverage in COVERAGE_LABEL
        ? [
            {
              dimension: a.dimension,
              level: a.level,
              coverage: a.coverage as Coverage,
              missing: texts(a.missing),
              deciding: texts(a.deciding),
            },
          ]
        : []
  );
  // A record that does not assess all three dimensions is not shown at all.
  const byDimension = DIMENSIONS.map((d) => assessments.filter((a) => a.dimension === d));
  if (byDimension.some((list) => list.length !== 1)) return null;

  const findings = (Array.isArray(record.findings) ? record.findings : [])
    .flatMap((f): DecisionFinding[] => {
      const claim = isRecord(f) ? text(f.claim) : null;
      if (!isRecord(f) || !claim || !oneOf(LEVELS, f.level)) return [];
      return [
        {
          id: text(f.id) ?? (f.claim as string),
          claim: f.claim as string,
          label: claimLabel(f.claim, f.title),
          dimension: oneOf(DIMENSIONS, f.dimension) ? f.dimension : null,
          level: f.level,
          basis: text(f.basis),
          byGrant: f.grant === true,
          examples: texts(f.examples),
          facts: readFacts(f.facts),
        },
      ];
    })
    .sort((a, b) => LEVELS.indexOf(b.level) - LEVELS.indexOf(a.level) || a.label.localeCompare(b.label));

  return {
    authoritative: record.authoritative === true,
    verdict: record.verdict,
    decidingRow: text(record.deciding_row),
    policyVersion: text(record.policy_version),
    assessments: byDimension.map((list) => list[0] as DecisionAssessment),
    findings,
  };
}
