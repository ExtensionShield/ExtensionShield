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

/**
 * Titles for the decision table's claims (ADR 0006), in plain words. A policy
 * rule finding carries its own sentence in the record; a claim without either is
 * shown by its name.
 */
export const CLAIM_TITLE = {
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
export function claimLabel(claimId, title) {
  const stated = text(title);
  if (stated) return stated;
  const id = text(claimId) ?? "";
  if (id.startsWith("rulepack.")) return "A policy rule matched";
  if (CLAIM_TITLE[id]) return CLAIM_TITLE[id];
  const words = id.replace(/[._]+/g, " ").trim();
  return words ? words[0].toUpperCase() + words.slice(1) : "Unnamed finding";
}

const FACT_SOURCES = ["manifest", "store listing", "policy rule"];

/** The facts a finding rests on: `{source, item}` pairs, unknown sources dropped. */
function readFacts(value) {
  return (Array.isArray(value) ? value : [])
    .filter((f) => isRecord(f) && FACT_SOURCES.includes(f.source) && text(f.item))
    .map((f) => ({ source: f.source, item: text(f.item) }));
}

// Listing facts a gate records by the thing that is missing.
const MISSING_LISTING_ITEM = { "privacy policy": "no privacy policy link" };

/**
 * One line naming a finding's facts: "manifest: tabs, broad host access", or
 * what a policy rule matched. Null when the finding has none.
 */
export function factsLabel(facts) {
  const groups = new Map();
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
      label: claimLabel(f.claim, f.title),
      dimension: DIMENSIONS.includes(f.dimension) ? f.dimension : null,
      level: f.level,
      basis: text(f.basis),
      byGrant: f.grant === true,
      examples: texts(f.examples),
      facts: readFacts(f.facts),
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
