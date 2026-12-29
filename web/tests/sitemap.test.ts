import { describe, expect, it, vi } from "vitest";
import { GET as index } from "../app/sitemap.xml/route";
import { GET as section } from "../app/sitemaps/[file]/route";
import robots from "../app/robots";
import { fixtureSource } from "@/content/source";

vi.mock("server-only", () => ({}));

const locs = (xml: string) => [...xml.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1]);

describe("sitemap and robots", () => {
  it("indexes three section sitemaps", async () => {
    const xml = await (await index()).text();
    expect(locs(xml)).toEqual([
      "https://extensionshield.com/sitemaps/pages.xml",
      "https://extensionshield.com/sitemaps/articles.xml",
      "https://extensionshield.com/sitemaps/app.xml",
    ]);
  });

  it("lists the current site's indexable pages, without the retired Risk Score page or the apply form", async () => {
    const get = async (file: string) => (await section(new Request("http://x"), { params: Promise.resolve({ file }) })).text();
    const all = [...locs(await get("pages.xml")), ...locs(await get("articles.xml")), ...locs(await get("app.xml"))];
    const paths = all.map((u) => u!.replace("https://extensionshield.com", "")).sort();
    expect(all.every((u) => u?.startsWith("https://extensionshield.com/"))).toBe(true);
    expect(new Set(all).size).toBe(all.length);
    expect(paths).toEqual([
      "/", "/about", "/careers", "/challenge", "/challenge/nexus-spring-2026", "/chrome-extension-permissions",
      "/community", "/contribute", "/extension-governance", "/extension-security", "/free-extension-scanner",
      "/glossary", "/gsoc/ideas", "/guides", "/guides/audit-crx-zip-before-release",
      "/guides/browser-extension-supply-chain-attacks", "/guides/can-chrome-extensions-steal-data",
      "/guides/chrome-extension-allowlist-policy", "/guides/manifest-v3-extension-security",
      "/is-this-chrome-extension-safe", "/open-source", "/open-source/programs", "/privacy-policy", "/research",
      "/research/case-studies", "/research/case-studies/fake-ad-blockers", "/research/case-studies/honey",
      "/research/chrome-extension-risk-patterns-2026", "/research/chrome-web-store-ratings-do-not-prove-extension-safety",
      "/research/methodology", "/scan", "/scan/upload", "/terms",
    ]);
  });

  it("returns 404 for an unknown section", async () => {
    for (const file of ["drafts.xml", "pages", "../pages.xml"]) {
      expect((await section(new Request("http://x"), { params: Promise.resolve({ file }) })).status).toBe(404);
    }
  });

  it("lists only published Basic paths from the shared allowlist", async () => {
    const listed = vi.spyOn(fixtureSource, "listPages").mockResolvedValue([
      { path: "/about", dateModified: "2026-01-01" },
      { path: "/unregistered-example", dateModified: "2026-01-01" },
      { path: "/careers/apply", dateModified: "2026-01-01" },
    ]);
    try {
      const xml = await (await section(new Request("http://x"), { params: Promise.resolve({ file: "pages.xml" }) })).text();
      expect(locs(xml)).toEqual(["https://extensionshield.com/about", "https://extensionshield.com/research/methodology"]);
    } finally {
      listed.mockRestore();
    }
  });

  it("keeps noindex and removed pages crawlable so their noindex or 410 is seen", () => {
    const rules = robots().rules;
    const disallow = (Array.isArray(rules) ? rules[0] : rules)?.disallow;
    expect(disallow).toEqual(["/api/drupal/", "/api/preview"]);
    expect(robots().sitemap).toBe("https://extensionshield.com/sitemap.xml");
  });
});
