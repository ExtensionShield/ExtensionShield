import { describe, expect, it } from "vitest";
import { DECISION_ROWS } from "@/content/methodology";

describe("the homepage's decision rules", () => {
  it("are the published rows R3 to R6, in order, after the organization rows", () => {
    expect(DECISION_ROWS.map((r) => r.id)).toEqual(["R1", "R2", "R3", "R4", "R5", "R6"]);
    expect(DECISION_ROWS.slice(2).map((r) => r.verdict)).toEqual(["BLOCK", "NEEDS_REVIEW", "NEEDS_REVIEW", "ALLOW"]);
  });
});
