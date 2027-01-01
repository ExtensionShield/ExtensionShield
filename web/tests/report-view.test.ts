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
    expect(r.record.policy).toBe("0+abc");
  });

  it("names as deciding only the checks at the level that set the verdict", () => {
    // Every assessment lists the findings behind its own level, also at Note.
    const table = payload().decision_table;
    const assessments = [
      assessment("security", "note", "partial", ["a#1"]),
      assessment("privacy", "concern", "partial", ["b#1"]),
      assessment("governance", "concern", "partial", ["c#1"]),
    ];
    const deciding = (row: string) =>
      report(payload({ decision_table: { ...table, deciding_row: row, assessments } })).verdict.lead.tiles.filter((t) => t.deciding).map((t) => t.title);
    expect(deciding("R4")).toEqual(["Privacy", "Governance"]);
    expect(deciding("R5")).toEqual([]);
  });

  it("lists the engine's findings at their own level, with basis and places", () => {
    expect(report(payload()).findings).toEqual([
      { id: "network_send#1", claims: ["network_send"], title: "Sends data to external servers", dimension: "privacy", level: "concern", basis: "Code pattern", facts: [], places: [{ file: "background.js", line: 12 }], joins: [], matches: ["Known code pattern"] },
      { id: "network_code_pattern#2", claims: ["network_code_pattern"], title: "Code that can send network requests", dimension: "privacy", level: "note", basis: "Code pattern", facts: [], places: [], joins: [], matches: [] },
    ]);
  });

  it("joins two rules that say the same thing, and leaves out another service's opinion", () => {
    const rule = (id: string, title: string, level: string, items: string[]) => ({
      id, claim: `rulepack.review:${id}`, dimension: "governance", basis: "static_indicator", level, examples: [], title,
      facts: items.map((item) => ({ source: "policy rule", item })),
    });
    const findings = [
      rule("CWS_LIMITED_USE::R8", "Contacts external servers", "concern", ["the store listing was read", "External API calls detected in 1 finding(s)"]),
      rule("ENTERPRISE_GOV_BASELINE::R6", "Contacts external servers", "concern", ["External API calls detected in 1 finding(s)", "the listing declares no third parties"]),
      rule("ENTERPRISE_GOV_BASELINE::R11", "Lists risk indicators", "note", ["risk: critical"]),
    ];
    const r = report(payload({ decision_table: { ...payload().decision_table, findings } }));
    expect(r.findings.map((f) => [f.title, f.facts])).toEqual([
      ["Contacts external servers", ["A call to an outside server was matched once.", "The store listing names no third parties."]],
    ]);
  });

  it("keeps what the scan could not check apart from the findings", () => {
    const sast_results = { coverage: { unanalyzed_files: 2, skipped_files: [{ file: "a.js", reason: "did not finish this file (Timeout)" }], unanalyzed_examples: ["a.js", "b.js"] } };
    sast_results.coverage = { ...sast_results.coverage, code_files: 5, state: "partial" } as typeof sast_results.coverage;
    const { evidence, findings } = report(payload({ sast_results }));
    const code = evidence.coverage.find((c) => c.id === "code");
    expect(code).toMatchObject({ status: "Partial", detail: "3 of 5 code files analyzed." });
    expect(evidence.coverage.find((c) => c.id === "runtime")?.status).toBe("Not done yet");
    expect(code?.files).toEqual([{ name: "a.js", reason: "The code scan ran out of time." }, { name: "b.js", reason: null }]);
    expect(findings.some((f) => /coverage|network behavior/i.test(f.title))).toBe(false);
  });

  it("never claims 'Nothing found' for a partly analyzed layer and says what was not analyzed", () => {
    const r = report(payload());
    expect(r.verdict.lead.tiles.map((l) => l.levelLabel)).toEqual(["No findings in analyzed files", "Concern", "Note"]);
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
    const text = JSON.stringify(r);
    expect(text).not.toMatch(/"score"|confidence|\b92\b|\b90\b/i);
  });

  it("lists the permissions the manifest asks for", () => {
    expect(report(payload()).evidence.permissions.map((p) => [p.name, p.type])).toEqual([["storage", "Permission"], ["tabs", "Permission"], ["https://example.com/*", "Site access"]]);
  });

  it("tells a code match by its description, never by our rule's name or the code", () => {
    const hit = (line: number) => ({ check_id: "some_rule", path: "/app/extracted_x/a.js", start: { line }, extra: { severity: "WARNING", lines: "requires login", message: "Encodes or decodes Base64. The match is the call only.", metadata: { description: "Base64 calls" } } });
    const { evidence } = report(payload({ sast_results: { sast_findings: { "a.js": [hit(8), hit(8), hit(3)], "b.js": [hit(1)] } } }));
    expect(evidence.code).toEqual([
      { id: expect.any(String), title: "Base64 calls", text: "Encodes or decodes Base64. The match is the call only.", matches: 4, files: [{ name: "a.js", lines: [3, 8] }, { name: "b.js", lines: [1] }] },
    ]);
    expect(JSON.stringify(evidence)).not.toMatch(/c2\.|requires login|WARNING|extracted_/);
  });

  it("joins the policy rules that matched, leaves out another service's opinion and lists the rest apart", () => {
    const rule = (rule_id: string, finding: string, verdict: string, matched: string[], advisory = false) => ({ rule_id, rulepack: rule_id.split("::")[0], finding, verdict, matched, advisory });
    const base = payload().governance_bundle;
    const { evidence } = report(payload({
      governance_bundle: {
        ...base,
        rule_results: {
          rule_results: [
            rule("CWS_LIMITED_USE::R8", "Contacts external servers", "NEEDS_REVIEW", ["External API calls detected in 1 finding(s)"]),
            rule("ENTERPRISE_GOV_BASELINE::R6", "Contacts external servers", "NEEDS_REVIEW", ["the listing declares no third parties"]),
            rule("ENTERPRISE_GOV_BASELINE::R11", "Lists risk indicators", "NEEDS_REVIEW", ["risk: critical"], true),
            rule("CWS_LIMITED_USE::R5", "Can read or write the clipboard", "ALLOW", []),
          ],
        },
      },
    }));
    expect(evidence.rules).toMatchObject([
      { title: "Contacts external servers", status: "Needs a human review", book: "Chrome Web Store rules · Our baseline", facts: ["A call to an outside server was matched once.", "The store listing names no third parties."] },
    ]);
    expect(evidence.unmatchedRules).toEqual(["Can read or write the clipboard"]);
  });

  it("treats a verdict without a deciding table as an older report", () => {
    const r = report(payload({ decision_table: undefined, governance_bundle: { decision: { final_verdict: "BLOCK", final_reasons: ["SAST coverage missing; score capped at 80"] } } }));
    expect(r.verdict.lead).toMatchObject({ state: "assessments_unavailable", verdict: "BLOCK" });
    expect(r.outdated).toBe("older");
    expect(r.verdict.lead.reasons.join(" ")).not.toMatch(/score|\b80\b/);
    expect(r.verdict.lead.tiles.map((l) => l.levelLabel)).toEqual(["Assessments unavailable", "Assessments unavailable", "Assessments unavailable"]);
    expect(r.findings).toEqual([]);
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
    });
    expect(report(payload({ code_coverage: { status: "outdated" } })).outdated).toBe("older");
    expect(report(payload()).outdated).toBeNull();
  });

  it("rejects responses that are not a public Chrome extension report", () => {
    expect(buildReportView(null, ID)).toBeNull();
    expect(buildReportView({ extension_id: "123e4567-e89b-12d3-a456-426614174000" }, ID)).toBeNull();
    expect(buildReportView(payload({ extension_id: "../etc" }), ID)).toBeNull();
  });
});
