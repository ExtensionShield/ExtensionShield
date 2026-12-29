import { describe, expect, it, vi } from "vitest";

vi.mock("server-only", () => ({}));

const { EXAMPLES, EXAMPLE_RECORDS } = await import("@/components/home/examples");

const RANK = { none: 0, note: 1, concern: 2, violation: 3 } as const;
type Level = keyof typeof RANK;

/** The published table, rows R3 to R6 (no organization policy on the homepage). */
function decide(assessments: { level: Level; coverage: string }[]) {
  if (assessments.some((a) => a.level === "violation")) return { verdict: "BLOCK", row: "R3" };
  if (assessments.some((a) => a.level === "concern")) return { verdict: "NEEDS_REVIEW", row: "R4" };
  if (assessments.some((a) => a.coverage !== "complete")) return { verdict: "NEEDS_REVIEW", row: "R5" };
  return { verdict: "ALLOW", row: "R6" };
}

describe("homepage example scans", () => {
  it.each(EXAMPLE_RECORDS.map((r) => [r.id, r] as const))("%s is decided by the table", (_, record) => {
    const table = record.decision_table;
    // Each dimension takes the level of its strongest finding, and names the findings at that level.
    for (const a of table.assessments) {
      const own = table.findings.filter((f) => f.dimension === a.dimension);
      const top = own.reduce<Level>((m, f) => (RANK[f.level] > RANK[m] ? f.level : m), "none");
      expect(a.level).toBe(top);
      expect([...a.deciding].sort()).toEqual(top === "none" ? [] : own.filter((f) => f.level === top).map((f) => f.id).sort());
    }
    // Policy version 0 asks the same coverage of every dimension.
    expect(new Set(table.assessments.map((a) => a.coverage)).size).toBe(1);
    const { verdict, row } = decide(table.assessments);
    expect(table.verdict).toBe(verdict);
    expect(table.deciding_row).toBe(row);
    expect(record.final_verdict).toBe(verdict);
  });

  it("a declared fact is never shown as code, and code is always located", () => {
    for (const scan of EXAMPLES) {
      for (const layer of scan.layers) {
        for (const fact of layer.facts) {
          if (fact.kind === "code") expect(fact.detail).toMatch(/^[\w./-]+\.js:\d+$/);
          else expect(fact.detail ?? "").not.toMatch(/\.js:\d+/);
        }
      }
    }
  });

  it("covers each verdict row once, worded by the report model", () => {
    expect(EXAMPLES.map((s) => [s.verdictLabel, s.row, s.decidedBy])).toEqual([
      ["Needs review", "R4", "Decided by Privacy"],
      ["Allowed", "R6", "Nothing found in any layer"],
      ["Blocked", "R3", "Decided by Governance"],
      ["Needs review", "R5", "Decided by coverage"],
    ]);
    const partial = EXAMPLES[3];
    expect(partial?.layers.every((l) => l.levelLabel === "No findings in analyzed files" && l.coverageLabel === "Partly analyzed")).toBe(true);
    expect(partial?.coverageNote).toBe("3 of 41 code files were not analyzed, so this report cannot be Allowed until a scan analyzes all of it.");
  });

  it("the PDF tool shows the privacy concern from broad access and a missing privacy policy", () => {
    const pdf = EXAMPLES.find((e) => e.id === "example-pdf-tool")!;
    const privacy = pdf.layers[1]!;
    expect(privacy.deciding).toBe(true);
    expect(privacy.facts.map((f) => f.kind)).toEqual(["reach", "listing"]);
    expect(pdf.layers.filter((l) => l.deciding)).toHaveLength(1);
  });
});
