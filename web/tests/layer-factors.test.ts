/**
 * Port of the former Vite frontend/src/components/report/layerFactors.domain.test.js (since removed), plus
 * model-level tests for buildLayerModalModel based on what LayerModal.test.jsx
 * asserts through the component (open issues / cleared / not analyzed / about,
 * titles, severities, evidence file:line and snippets). No DOM.
 */
import { describe, expect, it } from "vitest";
import {
  REPORT_DOMAIN,
  REPORT_DOMAINS,
  buildLayerModalModel,
  domainForFactor,
  factorEvidenceCaption,
  factorEvidenceDetails,
  findingEvidenceDetails,
  humanizeFactor,
  isNotAnalyzed,
  triageFactors,
  type LayerFactor,
  type LayerFinding,
} from "../src/report/model/layerFactors";

const LEAK = /\/Users|\/home|extensions_storage|extracted_/;

describe("domainForFactor", () => {
  it("maps technical-security factors (code/malware/manifest) to Technical Security", () => {
    ["SAST", "Obfuscation", "Manifest"].forEach((name) => {
      expect(domainForFactor(name).id).toBe(REPORT_DOMAIN.TECHNICAL_SECURITY);
    });
  });

  it("maps permission/capture/network factors to Privacy & Data Access", () => {
    ["PermissionsBaseline", "PermissionCombos", "NetworkExfil", "CaptureSignals"].forEach((name) => {
      expect(domainForFactor(name).id).toBe(REPORT_DOMAIN.PRIVACY_DATA_ACCESS);
    });
  });

  it("maps policy factors to Governance / Policy / Disclosure", () => {
    ["ToSViolations", "Consistency", "DisclosureAlignment"].forEach((name) => {
      expect(domainForFactor(name).id).toBe(REPORT_DOMAIN.GOVERNANCE_POLICY);
    });
  });

  it("maps Webstore, ChromeStats, and Maintenance to Reputation & Maintenance Context", () => {
    ["Webstore", "ChromeStats", "Maintenance"].forEach((name) => {
      expect(domainForFactor(name).id).toBe(REPORT_DOMAIN.REPUTATION_MAINTENANCE);
    });
  });

  it("overrides category for ChromeStats: threat-intel is reputation CONTEXT, not Technical Security", () => {
    expect(domainForFactor("ChromeStats").id).toBe(REPORT_DOMAIN.REPUTATION_MAINTENANCE);
  });

  it("accepts either a factor object or a bare name", () => {
    expect(domainForFactor({ name: "Maintenance", severity: 0.6 }).id).toBe(REPORT_DOMAIN.REPUTATION_MAINTENANCE);
    expect(domainForFactor("Maintenance").id).toBe(REPORT_DOMAIN.REPUTATION_MAINTENANCE);
  });

  it("falls back to Technical Security for an unknown factor", () => {
    expect(domainForFactor("SomethingNew").id).toBe(REPORT_DOMAIN.TECHNICAL_SECURITY);
    expect(domainForFactor(undefined).id).toBe(REPORT_DOMAIN.TECHNICAL_SECURITY);
  });

  it("exposes the reputation context disclaimer note", () => {
    const rep = REPORT_DOMAINS.find((d) => d.id === REPORT_DOMAIN.REPUTATION_MAINTENANCE);
    expect(rep?.note).toMatch(/Context signal — informs confidence, not a standalone verdict/);
    // Chip labels stay distinct from the Security/Privacy/Governance layer titles.
    REPORT_DOMAINS.forEach((d) => {
      expect(["Security", "Privacy", "Governance"]).not.toContain(d.shortLabel);
    });
  });
});

describe("humanizeFactor domain annotation", () => {
  it("attaches the domain id and chip label to a humanized factor", () => {
    const webstore = humanizeFactor({ name: "Webstore", severity: 0.5 });
    expect(webstore.domain).toBe(REPORT_DOMAIN.REPUTATION_MAINTENANCE);
    expect(webstore.domainLabel).toBe("Reputation");

    const sast = humanizeFactor({ name: "SAST", severity: 0.5 });
    expect(sast.domain).toBe(REPORT_DOMAIN.TECHNICAL_SECURITY);
    expect(sast.domainLabel).toBe("Technical Security");
  });
});

// ---------------------------------------------------------------------------
// Model-level expectations taken from LayerModal.test.jsx.
// ---------------------------------------------------------------------------

const MODAL_FACTORS: LayerFactor[] = [
  { name: "Manifest", severity: 0.6, details: { description: "missing CSP in manifest", manifest_field: "content_security_policy" } },
  { name: "SAST", severity: 0.1 },
  { name: "NetworkExfil", severity: 0, details: { network_analysis_enabled: false, reason: "Rate limited" } },
];

const CSP_FINDING: LayerFinding = {
  title: "Extension Config missing CSP",
  severity: "medium",
  layer: "security",
  summary: "missing CSP in manifest",
  evidence: { available: true, kind: "manifest", manifestField: "content_security_policy", label: "missing CSP in manifest" },
};

describe("buildLayerModalModel: tab split", () => {
  const model = buildLayerModalModel({
    factors: MODAL_FACTORS,
    keyFindings: [CSP_FINDING],
    layerReasons: ["Security layer reason from scoring"],
  });

  it("splits into open issues, cleared, not analyzed and about", () => {
    // Same rank (2): the factor (0.6) outranks the medium finding (0.5).
    expect(model.issues.map((r) => r.title)).toEqual(["Extension Config", "Extension Config missing CSP"]);
    expect(model.cleared.map((r) => r.label)).toEqual(["Code Safety"]);
    expect(model.notAnalyzed.map((r) => r.title)).toEqual(["Data Sharing"]);
    expect(model.about).toEqual([{ id: "reason-0", text: "Security layer reason from scoring" }]);
    expect(model.all.map((f) => f.label)).toEqual(["Extension Config", "Code Safety", "Data Sharing"]);
  });

  it("gives the finding row its status, severity, caption and evidence rows", () => {
    const row = model.issues[1];
    expect(row).toMatchObject({
      id: "finding-extension config missing csp",
      title: "Extension Config missing CSP",
      category: "security",
      source: "manifest",
      status: "Issue",
      statusType: "issues",
      tone: "warn",
      severity: 0.5,
      evidence: "missing CSP in manifest",
      description: "missing CSP in manifest",
      sortRank: 2,
    });
    expect(row?.domain).toBeUndefined();
    expect(row?.evidenceRows).toEqual([{ key: "Manifest", value: "content_security_policy", kind: "text" }]);
  });

  it("gives the factor issue row its domain, description and evidence rows", () => {
    expect(model.issues[0]).toMatchObject({
      id: "factor-extension config",
      title: "Extension Config",
      category: "code",
      source: "code",
      domain: REPORT_DOMAIN.TECHNICAL_SECURITY,
      domainLabel: "Technical Security",
      status: "Issue",
      statusType: "issues",
      tone: "warn",
      severity: 0.6,
      evidence: "missing CSP in manifest",
      description: "Validates security settings in the extension manifest",
      sortRank: 2,
    });
    expect(model.issues[0]?.evidenceRows).toEqual([{ key: "Manifest", value: "content_security_policy", kind: "text" }]);
  });

  it("gives the not-analyzed row a neutral status and a coverage evidence row", () => {
    expect(model.notAnalyzed[0]).toMatchObject({
      id: "factor-data sharing",
      status: "Not analyzed",
      statusType: "unknown",
      tone: "neutral",
      severity: 0,
      evidence: "Rate limited",
      sortRank: 0,
      domainLabel: "Privacy & Data",
    });
    expect(model.notAnalyzed[0]?.evidenceRows).toEqual([
      { key: "Coverage", value: "Analyzer - Rate limited", kind: "text" },
    ]);
  });

  it("dedupes a factor issue whose title repeats a finding title", () => {
    const m = buildLayerModalModel({
      factors: [{ name: "Manifest", severity: 0.5 }],
      keyFindings: [{ ...CSP_FINDING, title: "extension config " }],
    });
    expect(m.issues.map((r) => r.title)).toEqual(["extension config "]);
  });
});

describe("buildLayerModalModel: other layers and empty states", () => {
  it("privacy layer: a high permission factor is open and network is not analyzed", () => {
    const m = buildLayerModalModel({
      factors: [
        { name: "PermissionsBaseline", severity: 0.8, details: { permission: "tabs" } },
        { name: "NetworkExfil", severity: 0, details: { network_analysis_enabled: false } },
      ],
      keyFindings: [],
    });
    expect(m.issues).toHaveLength(1);
    expect(m.issues[0]).toMatchObject({ title: "Permission Risk", status: "High severity", tone: "bad", sortRank: 3 });
    expect(m.issues[0]?.evidence).toBe("Sensitive permissions: tabs");
    expect(m.issues[0]?.evidenceRows).toEqual([{ key: "Permission", value: "tabs", kind: "text" }]);
    expect(m.notAnalyzed[0]?.evidenceRows).toEqual([
      { key: "Coverage", value: "Analyzer - network analysis was not available", kind: "text" },
    ]);
    expect(m.cleared).toEqual([]);
  });

  it("governance layer: low-severity factors are all cleared", () => {
    const m = buildLayerModalModel({
      factors: [
        { name: "ToSViolations", severity: 0.1 },
        { name: "DisclosureAlignment", severity: 0.1 },
      ],
      keyFindings: [],
    });
    expect(m.issues).toEqual([]);
    expect(m.notAnalyzed).toEqual([]);
    expect(m.cleared.map((r) => r.label)).toEqual(["Disclosure Accuracy", "Potential Policy Issue"]);
    expect(m.about).toEqual([]);
  });

  it("an issue with no structured evidence has no caption and no evidence rows", () => {
    const m = buildLayerModalModel({ factors: [{ name: "Obfuscation", severity: 0.7 }], keyFindings: [] });
    expect(m.issues[0]).toMatchObject({ title: "Hidden Code", status: "High severity", evidence: "" });
    expect(m.issues[0]?.evidenceRows).toEqual([]);
  });

  it("builds an empty model with no input", () => {
    expect(buildLayerModalModel()).toEqual({ all: [], issues: [], notAnalyzed: [], cleared: [], about: [] });
  });

  it("tags reputation factors with their domain so the context note can show", () => {
    const m = buildLayerModalModel({
      factors: [
        { name: "Webstore", severity: 0.5, details: { rating_avg: 2.1 } },
        { name: "SAST", severity: 0.5 },
      ],
      keyFindings: [],
    });
    expect(m.issues.map((r) => r.domainLabel).sort()).toEqual(["Reputation", "Technical Security"]);
    const rows = [...m.issues, ...m.notAnalyzed, ...m.cleared];
    expect(rows.some((r) => r.domain === REPORT_DOMAIN.REPUTATION_MAINTENANCE)).toBe(true);
    // The default modal fixture has no reputation factor.
    const plain = buildLayerModalModel({ factors: MODAL_FACTORS, keyFindings: [CSP_FINDING] });
    expect([...plain.issues, ...plain.notAnalyzed, ...plain.cleared]
      .some((r) => r.domain === REPORT_DOMAIN.REPUTATION_MAINTENANCE)).toBe(false);
  });

  it("threads the evidence map into the cleared/not-analyzed split", () => {
    const m = buildLayerModalModel({
      factors: [
        { name: "ChromeStats", severity: 0, confidence: 0.9 },
        { name: "Manifest", severity: 0.5, confidence: 0.9 },
      ],
      evidence: { code: true, threatIntel: false, listing: true, manifest: true },
    });
    expect(m.issues.map((r) => r.title)).toContain("Extension Config");
    expect(m.notAnalyzed.map((r) => r.title)).toContain("Threat Intel");
  });
});

describe("buildLayerModalModel: evidence file:line, snippets and leak guard", () => {
  it("renders a relative file:line and the snippet without local absolute paths", () => {
    const m = buildLayerModalModel({
      keyFindings: [{
        title: "Static analysis finding",
        severity: "high",
        layer: "security",
        evidence: {
          available: true,
          kind: "sast",
          filePath: "/home/user/ExtensionShield/extensions_storage/extracted_a/js/background.js",
          lineStart: 9,
          snippet: "chrome.tabs.query({})",
          label: "/home/user/ExtensionShield/extensions_storage/extracted_a/js/background.js:9",
        },
      }],
    });
    const row = m.issues[0];
    expect(row).toMatchObject({ status: "High severity", tone: "bad", severity: 0.8, sortRank: 3, source: "sast", evidence: "js/background.js:9" });
    expect(row?.evidenceRows).toEqual([
      { key: "File", value: "js/background.js:9", kind: "text" },
      { key: "Snippet", value: "chrome.tabs.query({})", kind: "snippet" },
    ]);
    expect(JSON.stringify(m)).not.toMatch(LEAK);
  });

  it("keeps a background.js:12 reference when the path has no archive-relative tail", () => {
    const m = buildLayerModalModel({
      factors: [],
      keyFindings: [{
        title: "Code path finding",
        severity: "high",
        layer: "security",
        evidence: {
          available: true,
          kind: "sast",
          filePath: "/home/user/ExtensionShield/extensions_storage/extracted_a/background.js",
          lineStart: 12,
          label: "/home/user/ExtensionShield/extensions_storage/extracted_a/background.js:12",
        },
      }],
    });
    const text = JSON.stringify(m);
    expect(text).toContain("background.js:12");
    expect(text).not.toMatch(LEAK);
  });

  it("formats a line range and sorts high before medium", () => {
    const m = buildLayerModalModel({
      keyFindings: [
        { title: "Medium one", severity: 0.5, evidence: { filePath: "a.js", lineStart: 3, lineEnd: 7 } },
        { title: "High one", severity: 0.9 },
      ],
    });
    expect(m.issues.map((r) => r.title)).toEqual(["High one", "Medium one"]);
    expect(m.issues[1]?.evidenceRows).toEqual([{ key: "File", value: "a.js:3-7", kind: "text" }]);
  });

  it("adds triggered gates as high-severity issues", () => {
    const m = buildLayerModalModel({
      gateResults: [
        { gate_id: "prohibited_permission", triggered: true, decision: "BLOCK", reasons: ["Uses debugger"] },
        { gate_id: "ignored_gate", triggered: false },
      ],
    });
    expect(m.issues).toHaveLength(1);
    expect(m.issues[0]).toMatchObject({
      id: "gate-prohibited_permission",
      title: "prohibited permission",
      category: "gate",
      source: "Gate",
      status: "BLOCK",
      tone: "bad",
      severity: 0.8,
      evidence: "Uses debugger",
      sortRank: 3,
    });
    expect(m.issues[0]?.evidenceRows).toEqual([
      { key: "Rule", value: "prohibited_permission", kind: "text" },
      { key: "Reason", value: "Uses debugger", kind: "text" },
    ]);
  });

  it("scrubs about reasons and drops ones that would leak", () => {
    const m = buildLayerModalModel({ layerReasons: ["see /Users/x/app.js", "", "id extracted_abc"] });
    expect(m.about).toEqual([{ id: "reason-0", text: "see app.js" }]);
  });
});

describe("other helpers used by the modal", () => {
  it("humanizeFactor statuses", () => {
    expect(humanizeFactor({ name: "Maintenance", severity: 0.8 }).status).toBe("Caution");
    expect(humanizeFactor({ name: "Maintenance", severity: 0.4 }).statusType).toBe("clear");
    expect(humanizeFactor({ name: "ToSViolations", severity: 0.8 }).status).toBe("High severity");
    expect(humanizeFactor({ name: "Unknown", severity: 0 }).label).toBe("Unknown");
  });

  it("triageFactors orders issues by severity and cleared alphabetically", () => {
    const { issues, notAnalyzed, cleared } = triageFactors([
      { name: "SAST", severity: 0.1 },
      { name: "CaptureSignals", severity: 0.5 },
      { name: "NetworkExfil", severity: 0, details: { network_analysis_enabled: false } },
      { name: "ToSViolations", severity: 0.9 },
      { name: "Webstore", severity: 0.2 },
    ]);
    expect(issues.map((i) => i.label)).toEqual(["Potential Policy Issue", "Screen Capture"]);
    expect(notAnalyzed.map((i) => i.label)).toEqual(["Data Sharing"]);
    expect(cleared.map((i) => i.label)).toEqual(["Code Safety", "Store Reputation"]);
  });

  it("isNotAnalyzed signals", () => {
    expect(isNotAnalyzed({ name: "SAST", details: { files_scanned: 0, deduped_findings: 0 } })).toBe(true);
    expect(isNotAnalyzed({ name: "ChromeStats", confidence: 0 })).toBe(true);
    expect(isNotAnalyzed({})).toBe(false);
    expect(isNotAnalyzed(null)).toBe(false);
  });

  it("factorEvidenceCaption and evidence rows", () => {
    expect(factorEvidenceCaption({ name: "PermissionCombos", details: { triggered_combos: ["debugger+tabs", "broad_host_access"] } }))
      .toBe("Combination: debugger + tabs, broad host access");
    expect(factorEvidenceCaption({ name: "Maintenance", details: { days_since_update: 1 } })).toBe("Last updated 1 day ago");
    expect(factorEvidenceCaption(null)).toBe("");
    expect(factorEvidenceDetails({ details: { rulepack: "cws", rule_id: "R1", snippet: "x()" } })).toEqual([
      { key: "Rule", value: "cws::R1", kind: "text" },
      { key: "Snippet", value: "x()", kind: "snippet" },
    ]);
    expect(findingEvidenceDetails({ evidence: { kind: "coverage", reason: "timeout" } })).toEqual([
      { key: "Reason", value: "timeout", kind: "text" },
      { key: "Coverage", value: "Analyzer - timeout", kind: "text" },
    ]);
  });
});
