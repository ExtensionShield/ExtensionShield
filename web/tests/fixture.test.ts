import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
// @ts-expect-error -- plain ESM script without type declarations
import { APPROVED, exportGuide } from "../scripts/export-fixture.mjs";

describe("approved fixture", () => {
  it("only contains the approved guide", () => {
    expect(APPROVED).toEqual(["audit-crx-zip-before-release"]);
  });

  it("matches the content published on the current site", async () => {
    for (const slug of APPROVED as string[]) {
      const committed = readFileSync(new URL(`../src/content/fixtures/guides/${slug}.json`, import.meta.url), "utf8");
      expect(JSON.parse(committed)).toEqual(await exportGuide(slug));
    }
  });

  it("refuses to export a slug that is not in the live sitemap", async () => {
    await expect(exportGuide("not-a-published-guide")).rejects.toThrow(/sitemap/);
  });
});
