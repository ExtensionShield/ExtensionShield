import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
// @ts-expect-error: plain ESM script without type declarations
import { contentRepo } from "../scripts/content-repo.mjs";
// @ts-expect-error: plain ESM script without type declarations
import { RETIRED_SCORE_WORDING } from "../scripts/export-fixture.mjs";
import { DECISION_ROWS, DECISION_VERSION, METHODOLOGY } from "@/content/methodology";

/**
 * The methodology page describes the decision engine. It must name the same
 * decision version and the same rows, in order, with the same verdicts.
 */
const engine = (file: string) => readFileSync(join(contentRepo() as string, "src", "extension_shield", file), "utf8");

describe("methodology matches the decision engine", () => {
  it("names the engine's DECISION_VERSION", () => {
    const version = engine("governance/decision_refresh.py").match(/^DECISION_VERSION = "([^"]+)"$/m)?.[1];
    expect(version, "DECISION_VERSION in decision_refresh.py").toBeTruthy();
    expect(DECISION_VERSION).toBe(version);
  });

  it("lists the table-mode rows in order, with their verdicts", () => {
    const source = engine("scoring/decision.py");
    const doc = source.slice(source.indexOf("Table mode"), source.indexOf("Baseline mode"));
    const rows = [...doc.matchAll(/^\s+(R\d)\s.*->\s*(ALLOW|NEEDS_REVIEW|BLOCK)\s*$/gm)].map((m) => [m[1], m[2]]);
    expect(rows.length, "table-mode rows in decision.py").toBeGreaterThan(0);
    expect(DECISION_ROWS.map((r) => [r.id, r.verdict])).toEqual(rows);
    for (const [id] of rows) expect(source, `${id} is used by resolve()`).toContain(`"${id}"`);
  });

  it("renders every row in the decision table", () => {
    const table = METHODOLOGY.sections.flatMap((s) => s.blocks).find((b) => b.type === "table");
    expect(table?.type === "table" && table.rows.map((r) => r[0])).toEqual(DECISION_ROWS.map((r) => r.id));
  });

  it("uses no retired score wording", () => {
    expect(JSON.stringify(METHODOLOGY)).not.toMatch(RETIRED_SCORE_WORDING as RegExp);
  });
});
