import { describe, expect, it } from "vitest";
import { buildReportView, type ReportPageView } from "../src/report/view";

// A made-up extension in the shape of GET /api/scan/results/{id}. Not a real listing.
const ID = "abcdefghijklmnopabcdefghijklmnop";

const assessment = (dimension: string, level: string, coverage: string, deciding: string[] = [], missing: string[] = []) => ({
  dimension, level, coverage, deciding, missing,
});

function payload(overrides: Record<string, unknown> = {}) {
  return {
    extension_id: ID,
    extension_name: "Example Notes",
    status: "completed",
    timestamp: "2026-12-01T10:00:00+00:00",
    manifest: { name: "__MSG_name__", version: "2.4.0", manifest_version: 3, permissions: ["storage", "tabs"], host_permissions: ["https://example.com/*"] },
    metadata: { title: "Example Notes", version: "2.4.0", user_count: 1200, rating: 4.4, description: "Notes in your browser." },
    publisher_disclosures: { trader_status: "TRADER", privacy_policy_url: "https://example.com/privacy", developer_website_url: "javascript:alert(1)", support_email: "help@example.com" },
    overall_security_score: 92,
    security_score: 90,
    overall_confidence: 0.8,
    scoring_v2: { decision: "ALLOW", overall_score: 92, confidence: 0.9 },
    governance_bundle: {
      decision: { final_verdict: "NEEDS_REVIEW", final_reasons: ["Sends data to external servers — review its destinations"] },
      signal_pack: { network: { enabled: false }, sast: { scan_error: false, code_files: 10, unanalyzed_files: 2 } },
    },
    sast_results: {
      sast_findings: {
        "background.js": [{ check_id: "network_send", path: "background.js", start: { line: 12 }, extra: { severity: "WARNING", lines: "fetch(url)" } }],
      },
    },
    code_coverage: { status: "partial", current: true, code_files: 10, unanalyzed_files: 2 },
    decision_table: {
      authoritative: true,
      verdict: "NEEDS_REVIEW",
      deciding_row: "R4",
      policy_version: "0+abc",
      assessments: [
        assessment("security", "none", "partial"),
        assessment("privacy", "concern", "partial", ["network_send#1"]),
        assessment("governance", "note", "partial"),
      ],
      findings: [
        { id: "network_code_pattern#2", claim: "network_code_pattern", dimension: "privacy", basis: "static_indicator", level: "note", examples: [] },
        { id: "network_send#1", claim: "network_send", dimension: "privacy", basis: "static_indicator", level: "concern", examples: ["background.js:12"] },
      ],
    },
    ...overrides,
  };
}

const report = (body: unknown) => {
  const view = buildReportView(body, ID);
  if (view?.kind !== "report") throw new Error(`expected a report, got ${view?.kind}`);
  return view as Extract<ReportPageView, { kind: "report" }>;
};

describe("buildReportView", () => {
  it("leads with the served verdict and the deciding row's sentence", () => {
    const r = report(payload());
    expect(r.name).toBe("Example Notes");
    expect(r.verdict.lead).toMatchObject({ state: "assessed", verdict: "NEEDS_REVIEW", verdictLabel: "Needs review", row: "R4" });
    expect(r.verdict.headline).toBe("Some findings need a human review before you install.");
    expect(r.verdict.evidence).toMatchObject({
      assessments: ["Security: Nothing found. Partly analyzed.", "Privacy: Concern. Partly analyzed.", "Governance: Note. Partly analyzed."],
      findings: ["Concern: Sends data to external servers (Code pattern) background.js:12"],
      notes: 1,
      policyVersion: "0+abc",
    });
  });

  it("never claims 'Nothing found' for a partly analyzed layer and says what was not analyzed", () => {
    const r = report(payload());
    expect(r.layers.map((l) => l.levelLabel)).toEqual(["No findings in analyzed files", "Concern", "Note"]);
    expect(r.verdict.lead.coverageNote).toBe("2 of 10 code files were not analyzed, so this report cannot be Allowed until a scan analyzes all of it.");
  });

  it("shows the listing facts, description and publisher links, dropping links that are not web links", () => {
    const r = report(payload());
    expect(r.facts).toMatchObject({ users: 1200, rating: 4.4, version: "2.4.0", versionLabel: "Scanned version" });
    expect(r.description).toBe("Notes in your browser.");
    expect(r.publisher).toEqual({
      trader: expect.objectContaining({ label: "Trader" }),
      website: null,
      supportEmail: "help@example.com",
      privacyPolicy: "https://example.com/privacy",
    });
    expect(r.storeUrl).toBe(`https://chromewebstore.google.com/detail/_/${ID}`);
  });

  it("skips untranslated description placeholders", () => {
    const r = report(payload({ metadata: {}, manifest: { name: "x", version: "1", description: "__MSG_desc__" } }));
    expect(r.description).toBeNull();
  });

  it("never carries a score or confidence, whatever the response holds", () => {
    const r = report(payload());
    const text = JSON.stringify({ ...r, evidenceDetails: undefined, layers: undefined, reputationNote: undefined });
    expect(text).not.toMatch(/"score"|confidence|\b92\b|\b90\b/i);
  });

  it("builds the evidence tabs with the current site's counts", () => {
    const { evidenceDetails: d } = report(payload());
    expect(d.permissions.map((p) => [p.name, p.type, p.risk])).toEqual([["storage", "API", "Low"], ["tabs", "API", "High"], ["https://example.com/*", "Host", "Medium"]]);
    expect(d.code).toEqual([expect.objectContaining({ rule: "network_send", severity: "WARNING", file: "background.js", line: 12, snippet: "fetch(url)" })]);
    expect(d.network.map((n) => n.status)).toEqual(["Declared access"]);
    expect(Object.keys(d.counts)).toEqual(["permissions", "manifest", "code", "network", "governance", "coverage"]);
    expect(d.counts.permissions).toBe(3);
  });

  it("treats a verdict without a deciding table as an older report", () => {
    const r = report(payload({ decision_table: undefined, governance_bundle: { decision: { final_verdict: "BLOCK", final_reasons: ["SAST coverage missing; score capped at 80"] } } }));
    expect(r.verdict.lead).toMatchObject({ state: "assessments_unavailable", verdict: "BLOCK", notice: expect.stringContaining("older scanner version") });
    expect(r.verdict.lead.reasons.join(" ")).not.toMatch(/score|\b80\b/);
    expect(r.layers.map((l) => l.levelLabel)).toEqual(["Assessments unavailable", "Assessments unavailable", "Assessments unavailable"]);
    expect(r.verdict.evidence).toBeNull();
  });

  it("withholds a decision made by an organization's policy", () => {
    const r = report(payload({ decision_table: undefined, governance_bundle: { decision: { final_verdict: "BLOCK", final_authority: "org_block" } } }));
    expect(r.verdict.lead.state).toBe("unavailable");
  });

  it("shows the unavailable state when the store no longer lists the extension", () => {
    expect(buildReportView(payload({ store_status: { status: "unavailable" } }), ID)).toEqual({
      kind: "unavailable", name: "Example Notes", extensionId: ID, historical: true,
    });
  });

  it("flags a partial scan and outdated code coverage", () => {
    expect(report(payload({ status: "failed", error: "download failed: all sources failed", final_verdict: "NEEDS_REVIEW" })).banners.partial).toEqual({
      message: "Partial report: We couldn't download the extension package. The limited findings below are based on available data (e.g. store listing).",
      canRescan: true,
    });
    expect(report(payload({ code_coverage: { status: "outdated" } })).banners.outdatedCoverage).toBe(true);
  });

  it("rejects responses that are not a public Chrome extension report", () => {
    expect(buildReportView(null, ID)).toBeNull();
    expect(buildReportView({ extension_id: "123e4567-e89b-12d3-a456-426614174000" }, ID)).toBeNull();
    expect(buildReportView(payload({ extension_id: "../etc" }), ID)).toBeNull();
  });
});
