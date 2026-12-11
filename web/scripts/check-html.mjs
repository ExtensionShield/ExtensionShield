#!/usr/bin/env node
/**
 * Raw-HTML acceptance check against a PRODUCTION build served by `next start`.
 * Fetches pages with plain HTTP (no JavaScript) and asserts what crawlers see.
 *
 * Usage: BASE=http://localhost:3000 node scripts/check-html.mjs
 */
import { readFileSync } from "node:fs";

const BASE = process.env.BASE || "http://localhost:3000";
const SITE = "https://extensionshield.com";
const slug = "audit-crx-zip-before-release";
const fixture = JSON.parse(
  readFileSync(new URL(`../src/content/fixtures/guides/${slug}.json`, import.meta.url), "utf8"),
);

let failed = 0;
const results = [];
const check = (name, ok, detail = "") => {
  results.push(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  (${detail})` : ""}`);
  if (!ok) failed++;
};
const decode = (s) =>
  s.replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#x27;|&#39;/g, "'");
const count = (html, re) => (html.match(re) || []).length;
const attr = (html, re) => {
  const m = html.match(re);
  return m ? decode(m[1]) : null;
};

async function get(path) {
  const res = await fetch(BASE + path, { redirect: "manual" });
  return { res, html: await res.text() };
}

// 1. The guide
{
  const path = `/guides/${slug}`;
  const { res, html } = await get(path);
  check(`${path} returns 200`, res.status === 200, String(res.status));
  check("exactly one <h1>", count(html, /<h1[\s>]/g) === 1, String(count(html, /<h1[\s>]/g)));
  const h1 = attr(html, /<h1[^>]*>([\s\S]*?)<\/h1>/);
  check("<h1> is the guide title", h1 === fixture.title, h1 ?? "missing");
  const title = attr(html, /<title>([\s\S]*?)<\/title>/);
  check("<title> is page-specific", title === `${fixture.title} | ExtensionShield`, title ?? "missing");
  check("exactly one <title>", count(html, /<title>/g) === 1);
  const desc = attr(html, /<meta name="description" content="([^"]*)"/);
  check("meta description matches", desc === fixture.description);
  const canonical = attr(html, /<link rel="canonical" href="([^"]*)"/);
  check("canonical is the production URL", canonical === `${SITE}${path}`, canonical ?? "missing");
  check("exactly one canonical", count(html, /rel="canonical"/g) === 1);
  check("og:url is the production URL", attr(html, /<meta property="og:url" content="([^"]*)"/) === `${SITE}${path}`);
  check("og:type is article", attr(html, /<meta property="og:type" content="([^"]*)"/) === "article");
  check("not noindex", !/<meta name="robots" content="[^"]*noindex/.test(html));
  const ld = [...html.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)].map((m) => JSON.parse(m[1]));
  const article = ld.flat().find((x) => x["@type"] === "TechArticle");
  check("JSON-LD TechArticle present", Boolean(article));
  check("JSON-LD headline and @id", article?.headline === fixture.title && article?.mainEntityOfPage?.["@id"] === `${SITE}${path}`);
  check("JSON-LD FAQPage present", ld.flat().some((x) => x["@type"] === "FAQPage"));
  const text = decode(html);
  const missingHeadings = fixture.sections.filter((s) => !text.includes(s.heading)).map((s) => s.id);
  check("every section heading in initial HTML", missingHeadings.length === 0, missingHeadings.join(", "));
  const missingAnchors = fixture.sections.filter((s) => !html.includes(`id="${s.id}"`)).map((s) => s.id);
  check("every section anchor preserved", missingAnchors.length === 0, missingAnchors.join(", "));
  const firstP = fixture.sections[0].blocks.find((b) => b.type === "p").text;
  check("body text in initial HTML", text.includes(firstP));
  check("no x-powered-by header", !res.headers.get("x-powered-by"));
  check("nosniff header", res.headers.get("x-content-type-options") === "nosniff");
  check("frame-deny header", res.headers.get("x-frame-options") === "DENY");
  check("no localhost or staging URL in HTML", !/https?:\/\/(localhost|127\.0\.0\.1|[a-z0-9.-]*staging)/i.test(html));
}

// 2. True 404s
for (const path of ["/guides/does-not-exist", "/guides/manifest-v3-extension-security"]) {
  const { res } = await get(path);
  check(`${path} returns 404 (not migrated / unknown)`, res.status === 404, String(res.status));
}

// 3. Homepage preview is not indexable
{
  const { res, html } = await get("/");
  check("/ (preview) returns 200", res.status === 200, String(res.status));
  check("/ (preview) is noindex", /<meta name="robots" content="noindex/.test(html));
  check("/ (preview) has one <h1>", count(html, /<h1[\s>]/g) === 1);
  const css = await Promise.all(
    [...html.matchAll(/<link rel="stylesheet" href="([^"]+)"/g)].map((m) => fetch(BASE + m[1]).then((r) => r.text())),
  );
  check("/ (preview) ships a prefers-reduced-motion rule", css.some((c) => c.includes("prefers-reduced-motion")));
}

console.log(results.join("\n"));
console.log(`\n${results.length - failed}/${results.length} checks passed against ${BASE}`);
process.exit(failed ? 1 : 0);
