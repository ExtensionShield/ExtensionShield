import { describe, it, expect } from "vitest";
import { readFileSync } from "fs";
import { join, dirname } from "path";
import { fileURLToPath } from "url";
import { REDIRECTS, REDIRECT_MAP, GONE, NOINDEX, ROUTING_MANIFEST, isNoindexPath } from "../redirects";
import { getSeoRoutes, getRoutesManifest, validateRedirects } from "../../../scripts/generate-sitemap.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROUTES_SOURCE = readFileSync(join(__dirname, "../routes.jsx"), "utf-8");

/**
 * The failure modes these catch are all silent: a redirect chain, a retired URL
 * left indexable, or a 301 pointing at a page that no longer exists. Each
 * quietly undoes the consolidation the redirects exist to perform.
 */
describe("redirect map", () => {
  const seoRoutes = getSeoRoutes(ROUTES_SOURCE);
  const manifest = getRoutesManifest(ROUTES_SOURCE);
  const indexablePaths = new Set(seoRoutes.map((r) => r.path));
  const knownPaths = new Set(manifest.static);

  it("passes the generator's own validation", () => {
    expect(validateRedirects(seoRoutes)).toEqual([]);
  });

  it("has no redirect chains (every target is a final destination)", () => {
    const sources = new Set(REDIRECTS.map((r) => r.from));
    const chains = REDIRECTS.filter((r) => sources.has(r.to));
    expect(chains).toEqual([]);
  });

  it("retires the numeric score page to the verdict methodology", () => {
    expect(REDIRECT_MAP["/extension-risk-score"]).toBe("/research/methodology");
    expect(indexablePaths.has("/extension-risk-score")).toBe(false);
  });

  it("has no duplicate or self-referential sources", () => {
    const froms = REDIRECTS.map((r) => r.from);
    expect(new Set(froms).size).toBe(froms.length);
    expect(REDIRECTS.filter((r) => r.from === r.to)).toEqual([]);
  });

  it("points every redirect at an indexable page, not another retired URL", () => {
    const bad = REDIRECTS.filter((r) => !indexablePaths.has(r.to));
    expect(bad).toEqual([]);
  });

  it("keeps every retired URL out of the sitemap", () => {
    const leaked = REDIRECTS.filter((r) => indexablePaths.has(r.from));
    expect(leaked).toEqual([]);
  });

  it("registers every retired URL as a known route so it 301s instead of 404ing", () => {
    const missing = REDIRECTS.filter((r) => !knownPaths.has(r.from));
    expect(missing).toEqual([]);
  });

  it("uses only site-relative targets (no off-origin redirects)", () => {
    const offOrigin = REDIRECTS.filter((r) => !r.to.startsWith("/") || r.to.startsWith("//"));
    expect(offOrigin).toEqual([]);
  });

  it("wires a client-side fallback for every retired URL", () => {
    // routes.jsx must actually spread REDIRECTS — importing it without using it
    // silently drops the in-app navigation fallback the docstring promises.
    expect(ROUTES_SOURCE).toContain("...REDIRECTS.map");
  });

  it("exports a flat map matching the array", () => {
    expect(Object.keys(REDIRECT_MAP).length).toBe(REDIRECTS.length);
    REDIRECTS.forEach((r) => expect(REDIRECT_MAP[r.from]).toBe(r.to));
  });
});

/**
 * ExtensionShield publishes its own extension research; it does not publish
 * competitor comparisons. The retired pages described CRXcavator in the present
 * tense while the service was already gone, which is the failure this guards.
 */
describe("competitor content", () => {
  const COMPETITORS = /crxcavator|crxplorer|spin\.ai|extension auditor/i;

  it("has no indexable route under /compare", () => {
    const seoRoutes = getSeoRoutes(ROUTES_SOURCE);
    expect(seoRoutes.filter((r) => r.path.startsWith("/compare"))).toEqual([]);
  });

  it("never redirects to a URL naming a competitor", () => {
    expect(REDIRECTS.filter((r) => COMPETITORS.test(r.to))).toEqual([]);
  });

  it("keeps competitor names out of routes.jsx entirely", () => {
    expect(COMPETITORS.test(ROUTES_SOURCE)).toBe(false);
  });
});

/**
 * Case study guardrails.
 *
 * These pages name real, shipping products in the context of fraud and malware.
 * A 2026-07-30 fact-check found all three then-live case studies carried ZERO
 * citations, and one asserted that a named product enabled "surveillance,
 * credential harvesting, and document exfiltration" while the single report
 * behind it concluded the opposite — "No evidence of data exfiltration,
 * backdoors, or malicious code execution was found". That page was retired.
 */
describe("case studies", () => {
  const CASE_STUDY_PAGES = ["HoneyCaseStudyPage.jsx", "FakeAdBlockersCaseStudyPage.jsx"];
  const routePaths = new Set(getRoutesManifest(ROUTES_SOURCE).static);

  const readPage = (f) => readFileSync(join(__dirname, "../../pages/research", f), "utf-8");

  /** Page source with comments stripped — the retired-claims check must look at
   *  what ships, not at the block comments documenting why it was removed. */
  const readPageBody = (f) =>
    readPage(f)
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/^\s*\/\/.*$/gm, "");

  it("lists only case studies whose page exists", async () => {
    const { caseStudies } = await import("../../data/caseStudiesData.js");
    for (const study of caseStudies) {
      expect(study.path, `${study.id} has no path`).toBeTruthy();
      expect(routePaths.has(study.path), `${study.path} is not a real route`).toBe(true);
    }
  });

  it("advertises no unbuilt work on the research index", async () => {
    const { caseStudies } = await import("../../data/caseStudiesData.js");
    const placeholders = caseStudies.filter(
      (s) => s.comingSoon || /coming soon/i.test(s.date || "")
    );
    expect(placeholders).toEqual([]);
  });

  it("cites at least three external sources on every case study", () => {
    for (const file of CASE_STUDY_PAGES) {
      const urls = readPage(file).match(/url: "https?:\/\/[^"]+"/g) || [];
      expect(urls.length, `${file} cites ${urls.length} sources`).toBeGreaterThanOrEqual(3);
    }
  });

  it("renders a visible sources list and a scope disclaimer on every case study", () => {
    for (const file of CASE_STUDY_PAGES) {
      const src = readPage(file);
      expect(src, `${file} has no sources block`).toContain("case-study-sources");
      expect(src, `${file} has no scope note`).toContain("case-study-scope");
    }
  });

  it("emits sources as schema.org citations", () => {
    for (const file of CASE_STUDY_PAGES) {
      expect(readPage(file), `${file} omits citation from its schema`).toContain('"citation"');
    }
  });

  it("does not reintroduce the retired unsourced claims", () => {
    for (const file of CASE_STUDY_PAGES) {
      const body = readPageBody(file);
      // Named a live product as enabling data theft, citing a report that
      // explicitly found no such evidence.
      expect(body, `${file} names Flexi PDF Reader`).not.toMatch(/Flexi PDF Reader/i);
      // A range no source states, fusing two non-cumulative studies.
      expect(body, `${file} restores the 20M-80M range`).not.toMatch(/20M\s*[–-]\s*80M/);
      // Legitimate brands rendered as the subject of a malware page.
      expect(body, `${file} puts a real brand in a stat tile`).not.toMatch(
        /stat-value">\s*Adblock Plus/i
      );
    }
  });
});

/**
 * Article guardrails.
 *
 * The split is deliberate: /research is original evidence built on our own scan
 * corpus, /guides is reference material synthesised from public documentation.
 * Calling synthesis "research" devalues the word for the audits that depend on
 * it, so the collection field is load-bearing and must stay accurate.
 */
describe("articles", () => {
  const indexablePaths = new Set(getSeoRoutes(ROUTES_SOURCE).map((r) => r.path));

  it("publishes 2 research pieces and 5 guides, all indexable", async () => {
    const { researchArticles, guideArticles, articlePath } = await import("../../data/articles/index.js");
    expect(researchArticles.length).toBe(2);
    expect(guideArticles.length).toBe(5);
    for (const a of [...researchArticles, ...guideArticles]) {
      expect(indexablePaths.has(articlePath(a)), `${articlePath(a)} is not indexable`).toBe(true);
    }
  });

  it("gives every article exactly one canonical URL", async () => {
    const { articles, articlePath } = await import("../../data/articles/index.js");
    const paths = articles.map(articlePath);
    expect(new Set(paths).size).toBe(paths.length);
  });

  it("requires a collection, a byline and key findings on every article", async () => {
    const { articles } = await import("../../data/articles/index.js");
    for (const a of articles) {
      expect(["research", "guide"], `${a.slug} collection`).toContain(a.collection);
      expect(a.author?.name, `${a.slug} has no byline`).toBeTruthy();
      expect(a.keyFindings?.length, `${a.slug} has no key findings`).toBeGreaterThan(0);
      expect(a.sources?.length, `${a.slug} cites too few sources`).toBeGreaterThanOrEqual(5);
    }
  });

  it("cites no competitor domain in any article's sources", async () => {
    const { articles } = await import("../../data/articles/index.js");
    const cited = articles.flatMap((a) => (a.sources || []).map((s) => s.url));
    expect(cited.filter((u) => /crxcavator|crxplorer|spin\.ai/i.test(u))).toEqual([]);
  });

  it("publishes no retired score figures", async () => {
    // ExtensionShield gives verdicts (Allow, Needs review, Block), not a
    // 0-100 score. The articles once quoted score statistics (a rating-score
    // correlation, score bands, a weighted formula); none may come back.
    const { articles } = await import("../../data/articles/index.js");
    // The page titles and descriptions in routes.jsx count too.
    const blob = JSON.stringify(articles) + ROUTES_SOURCE;
    expect(blob).not.toMatch(/\br = 0\.\d/);
    expect(blob).not.toMatch(/0[–-]100/);
    expect(blob).not.toMatch(/34\s*\/\s*33\s*\/\s*33/);
    expect(blob).not.toMatch(/security score|risk score|scored below|median score/i);
  });

  it("links to the methodology, never to the retired score page", async () => {
    const { articles } = await import("../../data/articles/index.js");
    expect(JSON.stringify(articles)).not.toContain("/extension-risk-score");
  });
});

describe("Open Source aliases, gone pages and noindex paths", () => {
  const seoRoutes = getSeoRoutes(ROUTES_SOURCE);
  const manifest = getRoutesManifest(ROUTES_SOURCE);
  const indexablePaths = new Set(seoRoutes.map((r) => r.path));

  it("301s the two GSoC aliases instead of a client-side jump", () => {
    expect(REDIRECT_MAP["/open-source/gsoc"]).toBe("/gsoc/ideas");
    expect(REDIRECT_MAP["/gsoc/community"]).toBe("/community");
    expect(ROUTES_SOURCE).not.toMatch(/path: "\/open-source\/gsoc"/);
    expect(ROUTES_SOURCE).not.toMatch(/path: "\/gsoc\/community"/);
  });

  it("answers /debug/theme with 410: no app route, no sitemap entry, no redirect", () => {
    expect(GONE).toContain("/debug/theme");
    for (const path of GONE) {
      expect(manifest.static).not.toContain(path);
      expect(indexablePaths.has(path)).toBe(false);
      expect(REDIRECT_MAP[path]).toBeUndefined();
    }
  });

  it("marks app, auth and report pages noindex, below each path too", () => {
    for (const path of ["/auth/callback", "/auth/diagnostics", "/settings", "/scan/history", "/careers/apply", "/scan/results/abc", "/reports/x", "/scan/progress/abc", "/scanner/progress/abc", "/scanner/results/abc"]) {
      expect(isNoindexPath(path), path).toBe(true);
    }
    for (const path of ["/", "/scan", "/scanner", "/scan/upload", "/careers", "/research/methodology", "/settingsx", "/authors"]) {
      expect(isNoindexPath(path), path).toBe(false);
    }
  });

  it("never lists a noindex page in the sitemap", () => {
    expect(seoRoutes.filter((r) => isNoindexPath(r.path))).toEqual([]);
  });

  it("publishes one manifest with redirects, gone and noindex", () => {
    expect(ROUTING_MANIFEST).toEqual({ version: 1, redirects: REDIRECT_MAP, gone: GONE, noindex: NOINDEX });
  });
});

describe("routing manifest", () => {
  // The full rule set, written out: a changed, added or removed redirect must
  // be a deliberate edit here too. web/edge/routing-manifest.json is a copy of
  // the generated file (web/scripts/sync-routing-manifest.mjs).
  it("redirects exactly these URLs", () => {
    expect(REDIRECT_MAP).toEqual({
      "/compare": "/extension-security",
      "/compare/spin-ai": "/extension-security",
      "/compare/crxcavator": "/extension-security",
      "/compare/crxplorer": "/extension-security",
      "/compare/extension-auditor": "/extension-security",
      "/crxcavator-alternative": "/extension-security",
      "/blog/spin-ai-vs-extensionshield": "/extension-security",
      "/blog/crxcavator-vs-extensionshield-2026": "/extension-security",
      "/blog/extension-auditor-vs-extensionshield": "/extension-security",
      "/blog/crxplorer-vs-extensionshield": "/extension-security",
      "/blog/best-chrome-extension-security-scanner-tools-2026": "/extension-security",
      "/blog/how-to-check-if-chrome-extension-is-safe": "/is-this-chrome-extension-safe",
      "/blog/dangerous-chrome-extension-permissions": "/chrome-extension-permissions",
      "/blog/read-and-change-all-your-data-extension-permission": "/chrome-extension-permissions",
      "/blog/all-urls-chrome-extension-permission": "/chrome-extension-permissions",
      "/blog/chrome-extension-scanner-vs-governance-platform": "/extension-governance",
      "/blog/extension-security-scoring-explained": "/research/methodology",
      "/blog/how-to-check-chrome-extension-permissions": "/chrome-extension-permissions",
      "/blog/how-to-audit-chrome-extension-before-installing": "/is-this-chrome-extension-safe",
      "/blog/enterprise-browser-extension-risk-management": "/guides/chrome-extension-allowlist-policy",
      "/blog/how-to-detect-malicious-chrome-extensions": "/guides/can-chrome-extensions-steal-data",
      "/blog": "/guides",
      "/blog/chrome-web-store-ratings-do-not-prove-extension-safety": "/research/chrome-web-store-ratings-do-not-prove-extension-safety",
      "/blog/top-risky-chrome-extensions-2026": "/research/chrome-extension-risk-patterns-2026",
      "/blog/can-chrome-extensions-steal-data": "/guides/can-chrome-extensions-steal-data",
      "/blog/browser-extension-supply-chain-attacks": "/guides/browser-extension-supply-chain-attacks",
      "/blog/manifest-v3-extension-security": "/guides/manifest-v3-extension-security",
      "/blog/chrome-extension-allowlist-policy": "/guides/chrome-extension-allowlist-policy",
      "/blog/audit-crx-zip-before-release": "/guides/audit-crx-zip-before-release",
      "/blog/how-hackers-use-browser-extensions-to-steal-data": "/guides/can-chrome-extensions-steal-data",
      "/blog/can-chrome-extensions-steal-cookies-sessions": "/guides/can-chrome-extensions-steal-data",
      "/blog/browser-extension-compliance-checklist": "/guides/chrome-extension-allowlist-policy",
      "/extension-permissions": "/chrome-extension-permissions",
      "/chrome-extension-security-scanner": "/free-extension-scanner",
      "/browser-extension-risk-assessment": "/research/methodology",
      "/research/case-studies/pdf-converters": "/guides/can-chrome-extensions-steal-data",
      "/research/benchmarks": "/research/methodology",
      "/scanner": "/scan",
      "/dashboard": "/scan",
      "/analysis": "/scan",
      "/sample-report": "/research/case-studies/honey",
      "/extension-risk-score": "/research/methodology",
      "/open-source/gsoc": "/gsoc/ideas",
      "/gsoc/community": "/community",
    });
  });

  it("answers 410 for exactly these URLs", () => {
    expect(GONE).toEqual(["/debug/theme"]);
  });

  it("sends noindex for exactly these paths and below", () => {
    expect(NOINDEX).toEqual(["/auth", "/settings", "/scan/history", "/scan/progress", "/scan/results", "/scanner/progress", "/scanner/results", "/reports", "/careers/apply", "/extension", "/history", "/scan-history"]);
  });
});

describe("robots.txt", () => {
  const robots = readFileSync(join(__dirname, "../../../public/robots.txt"), "utf-8");
  it("does not block pages that carry noindex or 410, so crawlers can see it", () => {
    const disallowed = robots.split("\n").filter((l) => /^Disallow:/i.test(l)).map((l) => l.split(":")[1].trim());
    for (const path of [...NOINDEX, ...GONE]) {
      expect(disallowed.filter((d) => d && (path === d || path.startsWith(d.replace(/\/$/, "")))), path).toEqual([]);
    }
  });
});
