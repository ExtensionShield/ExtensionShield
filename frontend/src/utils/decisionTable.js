/**
 * Reads the decision table's record from a scan detail response (ADR 0006).
 *
 * The API serves it as `decision_table` on detail reads only. While
 * `authoritative` is false the record explains what the table would decide;
 * the verdict is still the one in `governance_bundle.decision`.
 */

const LEVELS = ["none", "note", "concern", "violation"];
const DIMENSIONS = ["security", "privacy", "governance"];
const VERDICTS = ["ALLOW", "NEEDS_REVIEW", "BLOCK"];

export const LEVEL_LABEL = {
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

export const BASIS_LABEL = {
  declared: "Declared by the extension or its listing",
  static_indicator: "Code pattern",
  static_flow: "Data flow in code",
  runtime_observed: "Observed while running",
  asserted: "Reported by a provider",
};

const isRecord = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const text = (value) => (typeof value === "string" && value.trim() ? value.trim() : null);
const texts = (value) => (Array.isArray(value) ? value.map(text).filter(Boolean) : []);

/** "network_send" -> "Network send"; a rulepack claim shows its rule id. */
export function claimLabel(claimId) {
  const id = text(claimId) ?? "";
  if (id.startsWith("rulepack.")) return `Rule ${id.slice(id.indexOf(":") + 1)}`;
  const words = id.replace(/[._]+/g, " ").trim();
  return words ? words[0].toUpperCase() + words.slice(1) : "Unnamed finding";
}

/** The record in display form, or null when the response has no usable record. */
export function readDecisionTable(raw) {
  const record = isRecord(raw) ? raw.decision_table : null;
  if (!isRecord(record) || !VERDICTS.includes(record.verdict)) return null;

  const assessments = (Array.isArray(record.assessments) ? record.assessments : [])
    .filter(
      (a) =>
        isRecord(a) &&
        DIMENSIONS.includes(a.dimension) &&
        LEVELS.includes(a.level) &&
        a.coverage in COVERAGE_LABEL
    )
    .map((a) => ({
      dimension: a.dimension,
      level: a.level,
      coverage: a.coverage,
      missing: texts(a.missing),
      deciding: texts(a.deciding),
    }));
  // A record that does not assess all three dimensions is not shown at all.
  if (DIMENSIONS.some((d) => assessments.filter((a) => a.dimension === d).length !== 1)) {
    return null;
  }

  const findings = (Array.isArray(record.findings) ? record.findings : [])
    .filter((f) => isRecord(f) && text(f.claim) && LEVELS.includes(f.level))
    .map((f) => ({
      id: text(f.id) ?? f.claim,
      claim: f.claim,
      label: claimLabel(f.claim),
      dimension: DIMENSIONS.includes(f.dimension) ? f.dimension : null,
      level: f.level,
      basis: text(f.basis),
      byGrant: f.grant === true,
      examples: texts(f.examples),
    }))
    .sort(
      (a, b) =>
        LEVELS.indexOf(b.level) - LEVELS.indexOf(a.level) || a.label.localeCompare(b.label)
    );

  return {
    authoritative: record.authoritative === true,
    verdict: record.verdict,
    decidingRow: text(record.deciding_row),
    policyVersion: text(record.policy_version),
    assessments: DIMENSIONS.map((d) => assessments.find((a) => a.dimension === d)),
    findings,
  };
}
