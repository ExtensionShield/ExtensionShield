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
    expect(view.verdict.lead.tiles.map((l) => [l.dimension, l.levelLabel])).toEqual([
      ["security", "Nothing found"],
      ["privacy", "Nothing found"],
      ["governance", "Concern"],
    ]);
  });

  it("names each finding once, in plain words, with what it rests on", () => {
    expect(view.findings.filter((f) => f.level === "concern").map((f) => [f.title, f.dimension, f.basis, f.facts])).toEqual([
      ["Uses a sensitive browser API", "governance", "Declared by the extension or its listing", ["It asks for a sensitive part of Chrome: tabCapture."]],
      [
        "Uses a sensitive browser API, and the listing declares no data categories",
        "governance",
        "Declared by the extension or its listing",
        ["It asks for a sensitive part of Chrome: tabCapture.", "The store listing names no kinds of data it collects."],
      ],
    ]);
  });

  it("names only governance as deciding", () => {
    expect(view.verdict.lead.tiles.filter((l) => l.deciding).map((l) => l.dimension)).toEqual(["governance"]);
  });
});
