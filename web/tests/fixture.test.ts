import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
// @ts-expect-error -- plain ESM script without type declarations
import { APPROVED, RETIRED_SCORE_WORDING, exportArticle } from "../scripts/export-fixture.mjs";
import { parsePublishedContent } from "@/content/contract";

const committed = (slug: string) =>
  JSON.parse(readFileSync(new URL(`../src/content/fixtures/articles/${slug}.json`, import.meta.url), "utf8"));

describe("approved fixtures", () => {
  it("contain every live guide and research article", () => {
    const collections = (APPROVED as string[]).map((slug) => committed(slug).collection);
    expect(collections.filter((c) => c === "guide")).toHaveLength(5);
    expect(collections.filter((c) => c === "research")).toHaveLength(2);
  });

  it("match the articles published on the current site", async () => {
    for (const slug of APPROVED as string[]) {
      expect(committed(slug)).toEqual(await exportArticle(slug));
    }
  });

  it("pass the contract and carry no retired score wording", () => {
    for (const slug of APPROVED as string[]) {
      const article = parsePublishedContent(committed(slug));
      expect(JSON.stringify(article)).not.toMatch(RETIRED_SCORE_WORDING);
    }
  });

  it("refuses to export a slug that is not in the live sitemap", async () => {
    await expect(exportArticle("not-a-published-guide")).rejects.toThrow();
  });
});
