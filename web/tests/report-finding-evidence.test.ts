/**
 * A report as the API serves it since "show the evidence behind every
 * finding": each table finding carries its own title and the facts it rests
 * on. Captured from the production API (read-only); the icon is left out.
 */
import { describe, expect, it } from "vitest";
import body from "./fixtures/report/finding-evidence-report.json";
import { buildReportView, type ReportPageView } from "../src/report/view";

const ID = "defekohaofmambflfpfoojkmfdpcbgko";
const view = buildReportView(body, ID) as Extract<ReportPageView, { kind: "report" }>;

describe("a report whose findings carry titles and facts", () => {
  it("keeps the verdict and the deciding layer", () => {
    expect(view.kind).toBe("report");
    expect(view.verdict.lead.verdictLabel).toBe("Needs review");
    expect(view.layers.map((l) => [l.layer, l.levelLabel])).toEqual([
      ["security", "Nothing found"],
      ["privacy", "Nothing found"],
      ["governance", "Concern"],
    ]);
  });

  it("names each key finding by what matched, with its evidence and rule", () => {
    expect(view.keyFindings.map((f) => [f.title, f.category, f.evidenceLabel])).toEqual([
      ["Uses a sensitive browser API", "Governance", "Evidence: Sensitive APIs detected: tabCapture"],
      [
        "Uses a sensitive browser API, and the listing declares no data categories",
        "Governance",
        "Evidence: the store listing was read; Sensitive APIs detected: tabCapture; the listing declares no data categories",
      ],
      ["Sensitive data access capabilities", "Permissions", "Evidence not linked"],
    ]);
    expect(view.keyFindings[0]?.details).toEqual([{ key: "Rule", value: "CWS_LIMITED_USE::R9" }]);
    expect(view.keyFindings[1]?.details).toEqual([{ key: "Rule", value: "CWS_LIMITED_USE::R2" }]);
    expect(view.issueOverview).toEqual({ high: 0, medium: 3, low: 0, info: 0, total: 3 });
  });

  it("files the findings under governance in the layer dialog", () => {
    const governance = view.layers.find((l) => l.layer === "governance");
    expect(governance?.topFindings).toEqual([
      "Uses a sensitive browser API",
      "Uses a sensitive browser API, and the listing declares no data categories",
    ]);
    expect(governance?.modal.issues).toHaveLength(3);
  });

  it("lists every table finding by its title in the evidence behind the verdict", () => {
    expect(view.verdict.evidence?.findings).toEqual([
      "Concern: Uses a sensitive browser API (Declared by the extension or its listing)",
      "Concern: Uses a sensitive browser API (Declared by the extension or its listing)",
      "Concern: Uses a sensitive browser API, and the listing declares no data categories (Declared by the extension or its listing)",
    ]);
  });
});

describe("the same report read back from the database", () => {
  it("still shows the governance checks kept in the view model", () => {
    // Read back from the database, the top-level copy is empty.
    const stored = { ...body, privacy_compliance: { governance_checks: [] } };
    const again = buildReportView(stored, ID) as Extract<ReportPageView, { kind: "report" }>;
    expect(again.keyFindings.map((f) => f.title)).toContain("Sensitive data access capabilities");
    expect(again.issueOverview.total).toBe(3);
  });
});
