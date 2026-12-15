import { describe, expect, it, vi } from "vitest";
import { ContractError, parsePublishedContent, parsePublishedPage } from "@/content/contract";
import { fixtureSource } from "@/content/source";
import openSource from "@/content/fixtures/pages/open-source.json";
import ideas from "@/content/fixtures/pages/gsoc--ideas.json";
import honey from "@/content/fixtures/articles/honey.json";
import glossary from "@/content/fixtures/pages/glossary.json";
import isItSafe from "@/content/fixtures/pages/is-this-chrome-extension-safe.json";
// @ts-expect-error -- plain ESM script without type declarations
import { RETIRED_SCORE_WORDING } from "../scripts/export-fixture.mjs";
// @ts-expect-error -- plain ESM script without type declarations
import { parseHtml, findAll } from "../scripts/extract-legacy.mjs";

vi.mock("server-only", () => ({}));

const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v));

describe("basic pages and cards", () => {
  it("serves every Basic page from the fixture, with no retired score wording", async () => {
    const paths = (await fixtureSource.listPages()).map((p) => p.path).sort();
    expect(paths).toEqual([
      "/about", "/careers", "/challenge/nexus-spring-2026", "/chrome-extension-permissions", "/community", "/contribute",
      "/extension-governance", "/extension-security", "/free-extension-scanner", "/glossary", "/gsoc/ideas",
      "/is-this-chrome-extension-safe", "/open-source", "/open-source/programs", "/privacy-policy",
    ]);
    for (const path of paths) {
      const page = await fixtureSource.getPage(path);
      expect(page?.path).toBe(path);
      expect(JSON.stringify(page)).not.toMatch(RETIRED_SCORE_WORDING);
    }
    expect(await fixtureSource.getPage("/admin")).toBeNull();
  });

  it("keeps the Open Source hub's six cards, external GitHub link included", () => {
    const cards = parsePublishedPage(openSource).sections[0]!.blocks[0]!;
    expect(cards.type).toBe("cards");
    if (cards.type !== "cards") return;
    expect(cards.items.map((c) => c.title)).toEqual([
      "GitHub Repository", "Contribute", "Open Source Programs", "Community", "Guides", "How We Decide",
    ]);
    expect(cards.items[0]!.href).toBe("https://github.com/ExtensionShield/ExtensionShield");
  });

  it("keeps idea difficulty, skills and goals", () => {
    const block = parsePublishedPage(ideas).sections[0]!.blocks[0]!;
    if (block.type !== "cards") throw new Error("expected cards");
    expect(block.items.every((c) => c.tag && c.chips?.length && c.points?.length)).toBe(true);
  });

  it("rejects unsafe card links and page paths", () => {
    for (const href of ["javascript:alert(1)", "//evil.example", "data:text/html,x"]) {
      const d = clone(openSource);
      (d.sections[0]!.blocks[0] as { items: { href?: string }[] }).items[0]!.href = href;
      expect(() => parsePublishedPage(d)).toThrow(ContractError);
    }
    for (const path of ["open-source", "/Open-Source", "/open-source/", "/a/../b"]) {
      expect(() => parsePublishedPage({ ...clone(openSource), path })).toThrow(/path/);
    }
  });

  it("treats empty optional card lists as absent, as Drupal sends them", () => {
    const d = clone(openSource) as unknown as { sections: { blocks: { items: Record<string, unknown>[] }[] }[] };
    d.sections[0]!.blocks[0]!.items[1] = { ...d.sections[0]!.blocks[0]!.items[1], chips: [], points: [] };
    const block = parsePublishedPage(d).sections[0]!.blocks[0]!;
    if (block.type !== "cards") throw new Error("expected cards");
    expect(block.items[1]).not.toHaveProperty("chips");
    expect(block.items[1]).not.toHaveProperty("points");
  });

  it("serves case studies under /research/case-studies only", async () => {
    expect(parsePublishedContent(honey).path).toBe("/research/case-studies/honey");
    expect(await fixtureSource.getArticle("research", "honey")).toBeNull();
    expect((await fixtureSource.listArticles("case-study")).map((a) => a.slug).sort()).toEqual(["fake-ad-blockers", "honey"]);
    expect(() => parsePublishedContent({ ...clone(honey), path: "/research/honey" })).toThrow(/path/);
  });
});

describe("legacy page extractor", () => {
  it("reads prerendered markup, keeping spaces around inline elements and decoding entities", () => {
    const doc = parseHtml('<div class="x"><p><strong>Core</strong> is &ldquo;open&rdquo; &amp; free</p><br><img src="a"></div>');
    const p = findAll(doc, (n: { tag: string }) => n.tag === "p")[0];
    const text = (n: unknown): string => (typeof n === "string" ? n : (n as { children: unknown[] }).children.map(text).join(""));
    expect(text(p)).toBe("Core is “open” & free");
  });
});

describe("landing pages and the glossary", () => {
  it("keeps the anchors the current site links to", () => {
    expect(parsePublishedPage(isItSafe).sections.map((s) => s.id)).toEqual(["checklist", "what-we-check", "examples"]);
    const ids = parsePublishedPage(glossary).sections.map((s) => s.id);
    for (const id of ["extension-permissions", "service-worker", "verdict", "governance", "store-listing-signals", "privacy-signals", "compliance-signals"]) {
      expect(ids).toContain(id);
    }
  });

  it("points every related glossary link at a term on the page", () => {
    const page = parsePublishedPage(glossary);
    const ids = new Set(page.sections.map((s) => s.id));
    const links = JSON.stringify(page).match(/\/glossary#[a-z0-9-]+/g) ?? [];
    expect(links.length).toBeGreaterThan(9);
    for (const link of links) expect(ids.has(link.slice("/glossary#".length)), link).toBe(true);
  });

  it("carries the search title only when it differs from the headline", () => {
    expect(parsePublishedPage(isItSafe).searchTitle).toBe("Is This Chrome Extension Safe?");
    expect(parsePublishedPage(glossary).searchTitle).toBeUndefined();
    expect(() => parsePublishedPage({ ...clone(glossary), searchTitle: 7 })).toThrow(ContractError);
  });
});
