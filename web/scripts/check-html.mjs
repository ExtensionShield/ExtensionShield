#!/usr/bin/env node
/**
 * Raw-HTML acceptance check against a PRODUCTION build served by `next start`.
 * Fetches pages with plain HTTP (no JavaScript) and asserts what crawlers see.
 *
 * Usage: BASE=http://localhost:3000 node scripts/check-html.mjs
 *
 * Report pages need a running scan API (SCAN_API_ORIGIN on the Next server)
 * and the IDs of reports it holds, by state:
 *   SCAN_REPORTS=assessed:<extension id>,older:<extension id>
 * Without it only /scan itself is checked.
 */
import { readFileSync } from "node:fs";

const BASE = process.env.BASE || "http://localhost:3000";
const SITE = "https://extensionshield.com";
import { APPROVED, RETIRED_SCORE_WORDING } from "./export-fixture.mjs";

const CASE_STUDIES = ["honey", "fake-ad-blockers"];
const PAGES = [
  "open-source", "open-source--programs", "contribute", "gsoc--ideas", "community", "about", "privacy-policy",
  "free-extension-scanner", "is-this-chrome-extension-safe", "chrome-extension-permissions", "extension-security",
  "extension-governance", "glossary", "careers", "challenge--nexus-spring-2026", "challenge", "careers--apply",
];
const pages = PAGES.map((name) =>
  JSON.parse(readFileSync(new URL(`../src/content/fixtures/pages/${name}.json`, import.meta.url), "utf8")),
);
const articles = [...APPROVED, ...CASE_STUDIES].map((slug) =>
  JSON.parse(readFileSync(new URL(`../src/content/fixtures/articles/${slug}.json`, import.meta.url), "utf8")),
);
/** The browser-tab title: the search title when there is one, as src/lib/site.ts builds it. */
const tabTitle = (item) => {
  const t = item.searchTitle ?? item.title;
  return t.includes("ExtensionShield") ? t : `${t} | ExtensionShield`;
};
const homepage = JSON.parse(
  readFileSync(new URL("../src/content/fixtures/homepage.json", import.meta.url), "utf8"),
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

const legacySections = {
  "/glossary": ["verdict", "risk-score"],
  "/research/chrome-extension-risk-patterns-2026": ["permission-prevalence", "rating-vs-score"],
  "/research/chrome-web-store-ratings-do-not-prove-extension-safety": ["permission-prevalence", "the-4-5-star-band"],
};

function checkLegacySection(path, html) {
  const section = legacySections[path];
  if (!section) return;
  const [target, alias] = section;
  const main = html.match(/<main[\s\S]+?<\/main>/)?.[0] ?? "";
  const pattern = new RegExp(`<section[^>]*\\sid="${target}"[^>]*>\\s*<span[^>]*\\sid="${alias}"[^>]*><\\/span>\\s*<h2[\\s>]`);
  check(`${path}#${alias} lands on the ${target} section`,
    count(main, new RegExp(`\\sid="${alias}"`, "g")) === 1 && pattern.test(main));
}

async function get(path, init = {}) {
  const res = await fetch(BASE + path, { redirect: "manual", ...init });
  return { res, html: await res.text() };
}

/** Every string a reader should find on the page, from the source article. */
function expectedText(a) {
  const out = [a.title, a.description, ...a.keyFindings];
  for (const s of a.sections) {
    out.push(s.heading);
    for (const b of s.blocks) {
      if (b.type === "p" || b.type === "h3") out.push(b.text);
      if (b.type === "rich") out.push(...richLeaves(b.content).filter((t) => typeof t === "string").map((t) => t.trim()).filter(Boolean));
      if (b.type === "list") out.push(...b.items);
      if (b.type === "table") out.push(...(b.caption ? [b.caption] : []), ...b.columns, ...b.rows.flat().filter(Boolean));
      if (b.type === "code") out.push(...(b.caption ? [b.caption] : []), b.code);
      if (b.type === "callout") out.push(...[b.title, b.text].filter(Boolean));
      if (b.type === "stat") out.push(...b.items.flatMap((i) => [i.value, i.label]));
      if (b.type === "steps") out.push(...b.items.flatMap((i) => [i.title, i.text].filter(Boolean)));
      if (b.type === "cards") out.push(...b.items.flatMap((c) => [c.title, c.text, c.tag, ...(c.chips ?? []), ...(c.points ?? [])].filter(Boolean)));
    }
  }
  out.push(...(a.faq ?? []).flatMap((f) => [f.q, f.a]), ...(a.sources ?? []).map((s) => s.title), ...a.internalLinks.map((l) => l.label));
  return out;
}

/** Every node in formatted text, depth first. */
const richLeaves = (nodes) => nodes.flatMap((n) => (typeof n === "string" ? [n] : [n, ...richLeaves(n.children ?? [])]));
const richLinks = (a) =>
  a.sections.flatMap((s) => s.blocks.filter((b) => b.type === "rich").flatMap((b) => richLeaves(b.content).filter((n) => n.tag === "a").map((n) => n.href)));
const cardLinks = (a) => a.sections.flatMap((s) => s.blocks.filter((b) => b.type === "cards").flatMap((b) => b.items.map((c) => c.href).filter(Boolean)));

// 1. Every article
for (const a of articles) {
  const path = a.path;
  const { res, html } = await get(path);
  check(`${path} returns 200`, res.status === 200, String(res.status));
  const h1 = attr(html, /<h1[^>]*>([\s\S]*?)<\/h1>/);
  check(`${a.slug}: one <h1>, the title`, count(html, /<h1[\s>]/g) === 1 && h1 === a.title, h1 ?? "missing");
  const title = attr(html, /<title>([\s\S]*?)<\/title>/);
  check(`${a.slug}: <title>, description, canonical and og:url`,
    count(html, /<title>/g) === 1 && title === tabTitle(a) &&
    attr(html, /<meta name="description" content="([^"]*)"/) === a.description &&
    count(html, /rel="canonical"/g) === 1 && attr(html, /<link rel="canonical" href="([^"]*)"/) === `${SITE}${path}` &&
    attr(html, /<meta property="og:url" content="([^"]*)"/) === `${SITE}${path}` &&
    attr(html, /<meta property="og:type" content="([^"]*)"/) === "article" &&
    !/<meta name="robots" content="[^"]*noindex/.test(html), title ?? "missing");
  const ld = [...html.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)].map((m) => JSON.parse(m[1])).flat();
  const schemaType = { research: "Report", "case-study": "Article", guide: "TechArticle" }[a.collection];
  const article = ld.find((x) => x["@type"] === schemaType);
  check(`${a.slug}: JSON-LD ${schemaType} and FAQPage`,
    article?.headline === a.title && article?.mainEntityOfPage?.["@id"] === `${SITE}${path}` &&
    (a.faq.length === 0 || ld.some((x) => x["@type"] === "FAQPage")));
  const text = decode(html);
  const missing = expectedText(a).filter((t) => !text.includes(t));
  check(`${a.slug}: rendered text matches the source (${expectedText(a).length} strings)`, missing.length === 0,
    missing.slice(0, 3).map((t) => t.slice(0, 60)).join(" | "));
  const anchors = a.sections.filter((s) => !html.includes(`id="${s.id}"`)).map((s) => s.id);
  check(`${a.slug}: every section anchor`, anchors.length === 0, anchors.join(", "));
  checkLegacySection(path, html);
  const links = [...a.sources.filter((s) => s.url).map((s) => s.url), ...a.internalLinks.map((l) => l.href), ...cardLinks(a)]
    .filter((href) => !html.includes(`href="${href.replace(/&/g, "&amp;")}"`));
  check(`${a.slug}: every source and related link`, links.length === 0, links.slice(0, 3).join(", "));
  const main = html.match(/<main[\s\S]+?<\/main>/)?.[0] ?? "";
  check(`${a.slug}: no retired score wording`, !RETIRED_SCORE_WORDING.test(decode(main)));
  check(`${a.slug}: no localhost or staging URL in HTML`, !/https?:\/\/(localhost|127\.0\.0\.1|[a-z0-9.-]*staging)/i.test(html));
}
{
  const { res } = await get(articles[0].path);
  check("security headers (no x-powered-by, nosniff, frame-deny)", !res.headers.get("x-powered-by") &&
    res.headers.get("x-content-type-options") === "nosniff" && res.headers.get("x-frame-options") === "DENY");
}

// 2. Every index
for (const [collection, path] of [["guide", "/guides"], ["research", "/research"], ["case-study", "/research/case-studies"]]) {
  const { res, html } = await get(path);
  const listed = articles.filter((a) => a.collection === collection)
    .sort((x, y) => y.datePublished.localeCompare(x.datePublished) || x.slug.localeCompare(y.slug));
  check(`${path} returns 200 with one <h1>`, res.status === 200 && count(html, /<h1[\s>]/g) === 1, String(res.status));
  check(`${path} canonical is the production URL`, attr(html, /<link rel="canonical" href="([^"]*)"/) === `${SITE}${path}` &&
    count(html, /rel="canonical"/g) === 1 && !/<meta name="robots" content="[^"]*noindex/.test(html));
  const main = html.match(/<main[\s\S]+?<\/main>/)?.[0] ?? "";
  // The list, without the pointers to the other collection that follow it.
  const list = main.split(/<section[^>]*(?:original-research|aria-label="More research")/)[0];
  const articlePaths = new Set(articles.map((a) => a.path));
  const hrefs = [...list.matchAll(/href="(\/(?:guides|research)\/[^"]+)"/g)].map((m) => m[1]).filter((h) => articlePaths.has(h));
  check(`${path} lists exactly its ${listed.length} articles, newest first`,
    JSON.stringify(hrefs) === JSON.stringify(listed.map((a) => a.path)), hrefs.join(", "));
  // Case-study cards carry the current index page's own card copy.
  const shown = collection === "case-study"
    ? ["Honey Extension Case Study", "17M monthly users at acquisition. $4B deal.", "Fake Ad Blockers", "Wolves in Sheep's Clothing"]
    : listed.flatMap((a) => [a.title, a.description]);
  check(`${path} shows each title and description`, shown.every((t) => decode(main).includes(t)));
}

// 3. True 404s, including an article requested under the other collection
for (const path of [
  "/guides/does-not-exist", "/research/does-not-exist",
  "/research/audit-crx-zip-before-release", "/guides/chrome-extension-risk-patterns-2026",
  "/research/case-studies/does-not-exist", "/research/honey", "/guides/fake-ad-blockers",
]) {
  const { res } = await get(path);
  check(`${path} returns 404`, res.status === 404, String(res.status));
}

// 4. The public homepage is indexable with its own title and canonical; an editor's preview of it is not
{
  const { res, html } = await get("/");
  const head = html.match(/<head[\s\S]*?<\/head>/)?.[0] ?? "";
  const meta = (attr, name) => decode(head.match(new RegExp(`<meta ${attr}="${name}" content="([^"]*)"`))?.[1] ?? "");
  const homeTitle = "Free Chrome Extension Scanner | ExtensionShield";
  check("/ returns 200", res.status === 200, String(res.status));
  check("/ is indexable: no robots noindex in the HTML or the headers",
    !/<meta name="robots"[^>]*noindex/.test(head) && !/noindex/i.test(res.headers.get("x-robots-tag") ?? ""));
  check("/ has the public title, description and self canonical",
    decode(head.match(/<title>([^<]*)<\/title>/)?.[1] ?? "") === homeTitle &&
    meta("name", "description").startsWith("Free, open-source Chrome extension scanner.") &&
    // Next.js writes the root URL without its slash; both name the same page.
    count(head, /<link rel="canonical"/g) === 1 &&
    new URL(head.match(/<link rel="canonical" href="([^"]+)"/)?.[1] ?? "x:").href === "https://extensionshield.com/");
  check("/ has Open Graph and Twitter tags for the homepage",
    meta("property", "og:title") === homeTitle && new URL(meta("property", "og:url") || "x:").href === "https://extensionshield.com/" &&
    meta("property", "og:image") === "https://extensionshield.com/_web/og.png" &&
    meta("name", "twitter:card") === "summary_large_image" && meta("name", "twitter:title") === homeTitle);
  check("/ description and title carry no score wording",
    !/\b0\s*[–-]\s*100\b|risk score|calibrated/i.test(`${homeTitle} ${meta("name", "description")}`));
  const { res: previewRes } = await get("/", { headers: { cookie: "es_preview=1" } });
  check("/ in an editor's preview is noindex and never stored",
    /noindex/.test(previewRes.headers.get("x-robots-tag") ?? "") && /no-store/.test(previewRes.headers.get("cache-control") ?? ""),
    `${previewRes.headers.get("x-robots-tag")} / ${previewRes.headers.get("cache-control")}`);
  check("/ has one <h1>", count(html, /<h1[\s>]/g) === 1);
  check("/ has the approved Learn more links and FAQ in initial HTML",
    decode(html).includes(homepage.featuredHeading) && homepage.featured.every(({ label, href }) =>
      decode(html).includes(label) && html.includes(`href="${href}"`)) &&
    homepage.faq.every(({ q }) => decode(html).includes(q)));
  check("/ scan entry in main points to /scan", /(href|action)="\/scan"/.test(html.match(/<main[\s\S]+?<\/main>/)?.[0] ?? ""));
  const page = decode(html);
  const main = html.match(/<main[\s\S]+?<\/main>/)?.[0] ?? "";
  // The page's one call to action, beside "How it decides": a button to the scanner. The scan field lives on /scan.
  const cta = main.match(/<a class="button [^"]*" href="\/scan">[\s\S]*?<\/a>/)?.[0] ?? "";
  check("/ the Scan an extension button opens /scan, and the page has no form",
    decode(cta).includes("Scan an extension") && !/<form[\s>]/.test(main));
  check("/ hero: visible headline in initial HTML",
    /<h1[^>]*id="home-title"[^>]*>/.test(main) &&
    (() => { const h = decode((main.match(/<h1[^>]*id="home-title"[^>]*>([\s\S]*?)<\/h1>/)?.[1] ?? "").replace(/<[^>]+>/g, "")).replace(/\s+/g, " ");
      return h.startsWith("See what a Chrome extension can read, change or track."); })());
  check("/ hero: only the headline, the changing word hidden from assistive technology",
    /<span[^>]*aria-hidden="true"[^>]*><span[^>]*data-state="still"[^>]*>/.test(main.match(/<h1[^>]*id="home-title"[\s\S]*?<\/h1>/)?.[0] ?? "") &&
    /<h1[^>]*id="home-title"[\s\S]*?<\/h1>\s*<\/div>/.test(main) &&
    !decode(main).includes("No account") && !decode(main).includes("See what it could read"));
  const hero = main.match(/<section[^>]*aria-labelledby="home-title"[\s\S]*?<\/figure>/)?.[0] ?? "";
  check("/ hero illustration: a labelled made-up example, finished in the HTML, told in text, after the headline",
    hero.includes(homepage.heroNote) && hero.indexOf("</h1>") < hero.indexOf("<figure") && !hero.includes('class="button') &&
    /<figure[^>]*><div class="[^"]+" data-hold="false" aria-hidden="true">/.test(hero) &&
    ["Example PDF tool", "Read and change all your data on all websites", "Could reach", "Every website you open",
      "No privacy policy", "Concern", "Nothing found", "Example verdict", "Needs review", "Decided by Privacy"]
      .every((text) => decode(hero).includes(text)) &&
    decode(hero).includes("Example PDF tool is made up."));
  check("/ the hero has no background video, video controls, or video artwork",
    !/<video[\s>]|Pause background animation|\/_web\/hero\//.test(html));
  const { html: openSourceHtml } = await get("/open-source");
  const pipeline = main.match(/<section id="what-we-check"[\s\S]*?<\/section>/)?.[0] ?? "";
  const problem = main.match(/<section id="the-problem"[\s\S]*?<\/section>/)?.[0] ?? "";
  const stages = ["Security", "Privacy", "Governance", "Verdict"];
  const exampleText = ["Illustration, not a real scan.", "Allowed", "Needs review", "Blocked", "Decided by Privacy",
    "Could reach", "Found in code", "Not analyzed"];
  check("the homepage pipeline follows the hero and walks through all three analysis layers in order",
    Boolean(pipeline) && main.indexOf(hero) < main.indexOf(pipeline) &&
    stages.every((label, i) => pipeline.includes(`>${label}<`) &&
      (i === 0 || pipeline.indexOf(`>${stages[i - 1]}<`) < pipeline.indexOf(`>${label}<`))) &&
    exampleText.every((text) => pipeline.includes(text)) &&
    ["step-by-step-guide", "how-verdicts-are-decided"].every((id) => pipeline.includes(`id="${id}"`)) &&
    !decode(pipeline).includes("See how we decide") && !openSourceHtml.includes('id="what-we-check"'));
  check("/ the illustrated scan is hidden from assistive technology, told in text, and starts finished",
    /<ul class="[^"]+" aria-label="Analysis layers"/.test(pipeline) &&
    /<div class="[^"]+" aria-hidden="true" data-leaving="false"><div class="[^"]+" id="step-by-step-guide">/.test(pipeline) &&
    pipeline.includes("it names the layer that decided it") && pipeline.includes('aria-label="Examples"') &&
    /data-node="verdict" id="how-verdicts-are-decided" data-state="shown"/.test(pipeline) &&
    decode(pipeline).includes("Example coupon finder: Needs review. This scan couldn’t confirm full coverage"));
  check("the access section sits between the hero and the pipeline, and works without JavaScript",
    Boolean(problem) && main.indexOf("</figure>") < main.indexOf(problem) && main.indexOf(problem) < main.indexOf(pipeline) &&
    problem.includes("Read and change all your data on all websites") &&
    /<input(?=[^>]*type="radio")(?=[^>]*name="access-view")(?=[^>]*value="reach")(?=[^>]*checked="")[^>]*>/.test(problem) &&
    /<input(?=[^>]*type="radio")(?=[^>]*name="access-view")(?=[^>]*value="found")[^>]*>/.test(problem) &&
    ["Could reach 4 of 4 sites.", "Needs review", "decided by Privacy", "Made-up extension and sites."]
      .every((text) => decode(problem).includes(text)));
  const open = main.match(/<section id="open-by-design"[\s\S]*?<\/section>/)?.[0] ?? "";
  const openText = decode(open.replace(/<[^>]+>/g, ""));
  check("/ Open by design: the rules as code from the decision table, and links to the code, coverage and community",
    open.includes('href="https://github.com/ExtensionShield/ExtensionShield"') &&
    open.includes('href="https://github.com/ExtensionShield/ExtensionShield/blob/master/src/extension_shield/scoring/decision.py"') &&
    open.includes('href="/research/methodology#coverage"') && open.includes('href="/community"') &&
    ['return "Blocked"', 'return "Needs review"', 'return "Allowed"'].every((t) => openText.includes(t)) &&
    openText.indexOf('"Blocked"') < openText.indexOf('"Needs review"') && openText.indexOf('"Needs review"') < openText.indexOf('"Allowed"') &&
    !/\b\d[\d,]*\s+(stars|forks|commits|contributors)\b/i.test(openText));
  const extension = main.match(/<section id="chrome-extension"[\s\S]*?<\/section>/)?.[0] ?? "";
  const extensionText = decode(extension.replace(/<[^>]+>/g, ""));
  check("/ the extension band links to its store listing, dates the rating, and labels the illustration",
    extension.includes('href="https://chromewebstore.google.com/detail/extension-shield/lgfembekgpcfapeemgalpeefnlikpobd"') &&
    /out of 5 from \d+ ratings/.test(extensionText) && /Chrome Web Store listing, as of [A-Z][a-z]{2} \d{4}\./.test(extensionText) &&
    extensionText.includes("Extensions in the illustration are made up.") && count(extension, /<blockquote[\s>]/g) >= 1);
  const ids = [...main.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]);
  check("/ one Scan button, beside How it decides; the page ends with the questions, and ids are unique",
    count(main, /<a class="button [^"]*" href="\/scan">/g) === 1 && Boolean(cta) && pipeline.includes(cta) &&
    !decode(main).includes("Check the next one") && ids.length === new Set(ids).size);
  check("/ illustrations are hidden from assistive technology",
    [...main.matchAll(/<svg[^>]*>/g)].every((m) => m[0].includes('aria-hidden="true"')));
  check("/ has no editor-written bands: the sections after the hero are part of the page",
    !/<section[^>]*id="live-reports"/.test(main));
  check("/ external links open safely",
    [...main.matchAll(/<a[^>]*href="https?:[^"]*"[^>]*>/g)].every((m) => m[0].includes('rel="noopener noreferrer"')));
  const homeLd = [...html.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)].map((m) => JSON.parse(m[1])).flat();
  const faqLd = homeLd.find((x) => x["@type"] === "FAQPage");
  check("/ FAQ: every question visible as <details>, and FAQPage JSON-LD matches it",
    count(main, /<details[\s>]/g) === homepage.faq.length &&
    homepage.faq.every(({ q, a }) => page.includes(q) && page.includes(a)) &&
    JSON.stringify(faqLd?.mainEntity?.map((e) => [e.name, e.acceptedAnswer?.text])) === JSON.stringify(homepage.faq.map((f) => [f.q, f.a])));
  check("/ no score or calibration claims",
    !/\b\d{1,3}\s*\/\s*100\b|calibrated/i.test(page.replace(/<script[\s\S]*?<\/script>/g, "")));
  const css = await Promise.all(
    [...html.matchAll(/<link rel="stylesheet" href="([^"]+)"/g)].map((m) => fetch(BASE + m[1]).then((r) => r.text())),
  );
  check("/ ships a prefers-reduced-motion rule", css.some((c) => c.includes("prefers-reduced-motion")));
}

// 5. Basic pages: Open Source and its subpages. The careers form has its own checks below.
for (const p of pages.filter((page) => page.path !== "/careers/apply")) {
  const { res, html } = await get(p.path);
  check(`${p.path} returns 200`, res.status === 200, String(res.status));
  const h1 = attr(html, /<h1[^>]*>([\s\S]*?)<\/h1>/);
  check(`${p.path}: one <h1>, the title`, count(html, /<h1[\s>]/g) === 1 && h1 === p.title, h1 ?? "missing");
  check(`${p.path}: <title>, description, canonical and og:url, indexable`,
    attr(html, /<title>([\s\S]*?)<\/title>/) === tabTitle(p) &&
    attr(html, /<meta name="description" content="([^"]*)"/) === p.description &&
    count(html, /rel="canonical"/g) === 1 && attr(html, /<link rel="canonical" href="([^"]*)"/) === `${SITE}${p.path}` &&
    attr(html, /<meta property="og:url" content="([^"]*)"/) === `${SITE}${p.path}` &&
    !/<meta name="robots" content="[^"]*noindex/.test(html));
  const ld = [...html.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)].map((m) => JSON.parse(m[1])).flat();
  check(`${p.path}: JSON-LD WebPage`, ld.some((x) => x["@type"] === "WebPage" && x.url === `${SITE}${p.path}`));
  const expected = [p.title, ...(p.eyebrow ? [p.eyebrow] : []), ...p.intro, ...expectedText({ ...p, keyFindings: [], description: p.description })];
  const missing = expected.filter((t) => !decode(html).includes(t));
  check(`${p.path}: rendered text matches the source (${expected.length} strings)`, missing.length === 0,
    missing.slice(0, 3).map((t) => t.slice(0, 60)).join(" | "));
  const anchors = p.sections.filter((s) => !html.includes(`id="${s.id}"`)).map((s) => s.id);
  check(`${p.path}: every section anchor`, anchors.length === 0, anchors.join(", "));
  checkLegacySection(p.path, html);
  const links = [...p.internalLinks.map((l) => l.href), ...cardLinks(p), ...richLinks(p)].filter((href) => !html.includes(`href="${href}"`));
  check(`${p.path}: every card, text and related link`, links.length === 0, links.join(", "));
  check(`${p.path}: no markup from content (no inline handlers or javascript: links)`, !/<main[\s\S]*?(\son[a-z]+=|href="javascript:)[\s\S]*?<\/main>/i.test(html));
  if (p.image) {
    const img = html.match(new RegExp(`<img[^>]*alt="${p.image.alt.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}"[^>]*>`))?.[0] ?? "";
    const src = decode(attr(img, /\ssrc="([^"]+)"/) ?? "");
    const image = src ? await fetch(new URL(src, BASE)) : null;
    check(`${p.path}: header image with its alt text, served as an image`,
      Boolean(image?.ok) && /^image\/(webp|avif|png|jpeg)$/.test(image.headers.get("content-type") ?? ""),
      `${src} ${image?.status ?? "no img"}`);
  }
  const external = [...(html.match(/<main[\s\S]+?<\/main>/)?.[0] ?? "").matchAll(/<a[^>]*href="https?:[^"]*"[^>]*>/g)].map((m) => m[0]);
  check(`${p.path}: external links open safely`, external.every((a) => a.includes('rel="noopener noreferrer"')));
  const main = html.match(/<main[\s\S]+?<\/main>/)?.[0] ?? "";
  if (p.path === "/is-this-chrome-extension-safe") {
    check(`${p.path}#scan lands on the scan link`,
      count(main, /\sid="scan"/g) === 1 && /<a\b(?=[^>]*\sid="scan")(?=[^>]*\shref="\/scan")[^>]*>/.test(main));
  }
  check(`${p.path}: no retired score wording`, !RETIRED_SCORE_WORDING.test(decode(main.replace(/<svg[\s\S]*?<\/svg>/g, ""))));
}
{
  const { html } = await get("/community");
  const board = html.match(/<section id="contributors"[\s\S]*?<\/section>/)?.[0] ?? "";
  check("/community: contributor leaderboard rendered on the server",
    /Code contributors/.test(board) && (/commits?<\/span>/.test(board) || /See contributors on GitHub/.test(board)));
  check("/community: leaderboard links only to GitHub, maintainers excluded",
    [...board.matchAll(/href="([^"]+)"/g)].every((m) => m[1].startsWith("https://github.com/")) && !/>(Stanzin7|Stanfordy)</i.test(board));
  const tabs = html.match(/<nav[^>]*aria-label="Community sections"[\s\S]*?<\/nav>/)?.[0] ?? "";
  check("/community: Leaderboard and Review queue tabs, Leaderboard current",
    /href="\/community" aria-current="page"/.test(tabs) && tabs.includes('href="/community?tab=queue"'));
  check("/community: a preview of the review queue, and Start reviewing asks a signed-out visitor to sign in",
    /id="queue-preview-heading"/.test(html) && /href="(\/scan\/history\?signin|\/auth\/sign-in\?next=[^"]+)"[^>]*>Start reviewing/.test(html));
  check("/community: no made-up figures from the old Your Impact panel", !/Your Impact|Points Earned|Verified Reviews/i.test(decode(html)));
  const { html: queue } = await get("/community?tab=queue&page=2");
  check("/community?tab=queue: the queue tab is current, canonical stays /community, indexable",
    /href="\/community\?tab=queue" aria-current="page"/.test(queue) && /id="queue-heading"/.test(queue) &&
    attr(queue, /<link rel="canonical" href="([^"]*)"/) === `${SITE}/community` && !/<meta name="robots" content="[^"]*noindex/.test(queue));
}

// 5b. Methodology: kept in git (src/content/methodology.ts), not in Drupal
{
  const path = "/research/methodology";
  const { res, html } = await get(path);
  const text = decode(html);
  check(`${path} returns 200`, res.status === 200, String(res.status));
  check(`${path}: one <h1>, canonical, indexable`,
    count(html, /<h1[\s>]/g) === 1 && attr(html, /<h1[^>]*>([\s\S]*?)<\/h1>/) === "How we analyze extensions" &&
    attr(html, /<link rel="canonical" href="([^"]*)"/) === `${SITE}${path}` &&
    !/<meta name="robots" content="[^"]*noindex/.test(html));
  const rows = [...html.matchAll(/<th scope="row">(R\d)<\/th>/g)].map((m) => m[1]);
  check(`${path}: decision table rows R1 to R6 in order`, JSON.stringify(rows) === JSON.stringify(["R1", "R2", "R3", "R4", "R5", "R6"]), rows.join(","));
  check(`${path}: verdicts are Allow, Needs review, Block only`,
    ["Allow", "Needs review", "Block"].every((v) => text.includes(`<td>${v}</td>`)) && !/<td>(ALLOW|NEEDS_REVIEW|BLOCK)<\/td>/.test(html));
  const ld = [...html.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)].map((m) => JSON.parse(m[1])).flat();
  check(`${path}: JSON-LD WebPage with a Research breadcrumb`,
    ld.some((x) => x["@type"] === "WebPage" && x.url === `${SITE}${path}` &&
      x.breadcrumb?.itemListElement?.[1]?.item === `${SITE}/research`));
  const main = html.match(/<main[\s\S]+?<\/main>/)?.[0] ?? "";
  check(`${path}: no retired score wording, no 0-100 score`, !RETIRED_SCORE_WORDING.test(decode(main)));
  check(`${path}: explains the three layers, with no credit card beyond the one Credits paragraph`,
    ["Security", "Privacy", "Governance"].every((layer) => main.includes(`>${layer}<`)) &&
    !/built on open source|open[ -]source credit|view the original project/i.test(decode(main)));
  check(`${path}: external links open safely`,
    [...main.matchAll(/<a[^>]*href="https?:[^"]*"[^>]*>/g)].every((m) => m[0].includes('rel="noopener noreferrer"')));
}

// 5c. The one credit to ThreatXtension (src/content/credits.ts): a short paragraph, last on
// Open Source and on the methodology, linking the project and the NOTICE that lists what is still used.
for (const path of ["/open-source", "/research/methodology"]) {
  const { html } = await get(path);
  const main = html.match(/<main[\s\S]+?<\/main>/)?.[0] ?? "";
  const sections = [...main.matchAll(/<section[^>]*id="([^"]+)"/g)].map((m) => m[1]);
  const credits = main.match(/<section[^>]*id="credits"[\s\S]*?<\/section>/)?.[0] ?? "";
  const text = decode(credits.replace(/<[^>]+>/g, ""));
  check(`${path}: one Credits section, last, naming ThreatXtension with a link to it and to the NOTICE`,
    sections.filter((id) => id === "credits").length === 1 && sections.at(-1) === "credits" &&
    credits.includes('href="https://github.com/barvhaim/ThreatXtension"') &&
    credits.includes('href="https://github.com/ExtensionShield/ExtensionShield/blob/master/docs/NOTICE"') &&
    text.includes("began from ThreatXtension") && text.includes("MIT-licensed") && count(text, /ThreatXtension/g) === 1);
  check(`${path}: the credit is one short paragraph and the name appears nowhere else on the page`,
    count(credits, /<p[\s>]/g) === 1 && text.length < 360 &&
    count(decode(main.replace(/<[^>]+>/g, "")), /ThreatXtension/g) === count(text, /ThreatXtension/g));
  check(`${path}: the credit makes no claim about how the code was written`,
    !/clean[- ]room|independent(ly)?|not a derivative|from scratch|fork/i.test(text));
}


// 5b. The careers form: noindex; ?role= shows that role's section above the form, from the page in Drupal.
{
  const apply = pages.find((page) => page.path === "/careers/apply");
  const { res, html } = await get("/careers/apply");
  check("/careers/apply: 200, noindex, canonical, its own title, no role picked",
    res.status === 200 && /<meta name="robots" content="noindex/.test(html) &&
    attr(html, /<link rel="canonical" href="([^"]*)"/) === `${SITE}/careers/apply` &&
    attr(html, /<title>([\s\S]*?)<\/title>/) === tabTitle(apply) &&
    apply.sections.every((s) => !html.includes(`id="${s.id}"`)));
  check("/careers/apply: the form posts to the API and offers every role",
    /<form[^>]*aria-label="Application"/.test(html) &&
    ["fullName", "email", "role", "linkedin", "github", "resumeLink", "note"].every((n) => html.includes(`name="${n}"`)) &&
    apply.sections.every((s) => html.includes(`<option value="${s.id}">`)));
  for (const role of apply.sections) {
    const { html: page } = await get(`/careers/apply?role=${role.id}`);
    const expected = [role.heading, ...expectedText({ ...apply, sections: [role], keyFindings: [], description: apply.description })];
    const missing = expected.filter((t) => !decode(page).includes(t));
    check(`/careers/apply?role=${role.id}: that role's section only, with its text (${expected.length} strings)`,
      page.includes(`id="${role.id}"`) && missing.length === 0 &&
      apply.sections.filter((s) => s.id !== role.id).every((s) => !page.includes(`id="${s.id}"`)),
      missing.slice(0, 3).map((t) => t.slice(0, 60)).join(" | "));
  }
  const { html: unknown } = await get("/careers/apply?role=__proto__");
  check("/careers/apply?role=<unknown>: the form without a role section", apply.sections.every((s) => !unknown.includes(`id="${s.id}"`)));
}

// 6. Header and footer reach every migrated section
{
  const { html } = await get("/open-source");
  const header = html.match(/<header[\s\S]*?<\/header>/)?.[0] ?? "";
  const footer = html.match(/<footer[\s\S]*?<\/footer>/)?.[0] ?? "";
  check("header: Scan and Research menus, Open source, About, GitHub, Sign In, as on the current site",
    ["/scan", "/scan/upload", "/auth/sign-in?next=%2Fopen-source", "/research", "/research/case-studies", "/research/methodology", "/guides", "/open-source", "/about",
      "https://github.com/ExtensionShield/ExtensionShield"].every((h) => header.includes(`href="${h}"`)) &&
    count(header, /<button[^>]*aria-expanded="false"[^>]*aria-controls=/g) === 3 && />Sign In<\/a>/.test(header));
  check("footer: the current site's destinations, without the retired Risk Score page",
    ["/scan", "/scan/upload", "/is-this-chrome-extension-safe", "/chrome-extension-permissions", "/extension-governance", "/research",
      "/research/case-studies", "/research/methodology", "/guides", "/about", "/open-source", "/challenge", "/community", "/careers",
      "/privacy-policy", "https://discord.gg/mgR4skWB"].every((h) => footer.includes(`href="${h}"`)) &&
    !footer.includes("extension-risk-score"));
}

// 6b. Structured data and anchors on the landing, glossary, careers and challenge pages
{
  const ldOf = (html) => [...html.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)].map((m) => JSON.parse(m[1])).flat();
  const { html: glossary } = await get("/glossary");
  const set = ldOf(glossary).find((x) => x["@type"] === "DefinedTermSet");
  check("/glossary: DefinedTermSet JSON-LD with each term, linked to its anchor on the page",
    set?.hasDefinedTerm?.length === 9 &&
    set.hasDefinedTerm.every((t) => glossary.includes(`id="${t.url.split("#")[1]}"`)) &&
    ["extension-permissions", "service-worker", "verdict", "governance", "store-listing-signals"].every((id) => glossary.includes(`id="${id}"`)));
  const { html: safe } = await get("/is-this-chrome-extension-safe");
  check("/is-this-chrome-extension-safe keeps its #checklist, #what-we-check and #examples anchors",
    ["checklist", "what-we-check", "examples"].every((id) => safe.includes(`id="${id}"`)));
  const { html: careers } = await get("/careers");
  const jobs = ldOf(careers).find((x) => x["@type"] === "ItemList");
  check("/careers: a JobPosting for each role card, and Apply links to the current site's form",
    jobs?.itemListElement?.length === 5 && jobs.itemListElement.every((i) => i.item["@type"] === "JobPosting") &&
    count(careers, /href="\/careers\/apply\?role=[a-z0-9-]+"/g) === 5);
  const { html: edition } = await get("/challenge/nexus-spring-2026");
  check("/challenge/nexus-spring-2026: Event JSON-LD and a link back to the challenge hub",
    ldOf(edition).some((x) => x["@type"] === "Event" && x.url === `${SITE}/challenge/nexus-spring-2026`) && edition.includes('href="/challenge"'));
  check("/challenge/nexus-spring-2026: verdicts, never risk levels, and the methodology link",
    decode(edition).includes("Block, and report it") && !/>(?:Low|Medium|High|Critical)</.test(edition) && edition.includes('href="/research/methodology"'));
  check("/glossary keeps the current site's bracketed anchors",
    ["mv3-(manifest-v3)", "sast-(static-application-security-testing)"].every((id) => glossary.includes(`id="${id}"`)));
}

// 6c. Carried over from the current site
{
  const ldOf = (html) => [...html.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)].map((m) => JSON.parse(m[1])).flat();
  const { html } = await get("/");
  check("/: site-wide Organization and WebSite JSON-LD, and the homepage SoftwareApplication",
    ["Organization", "WebSite", "SoftwareApplication"].every((t) => ldOf(html).some((x) => x["@type"] === t || x["@graph"]?.some((g) => g["@type"] === t))));
  check("/: no example report links now that the report section is gone",
    count(html, /href="\/scan\/results\/[a-p]{32}"/g) === 0);
  const { html: about } = await get("/about");
  check("/about: support email and the founder's Person JSON-LD",
    about.includes('href="mailto:support@extensionshield.com"') && ldOf(about).some((x) => x["@type"] === "Person"));
  const { html: privacy } = await get("/privacy-policy");
  check("/privacy-policy shows its Last updated date", /Last updated: <time dateTime="\d{4}-\d{2}-\d{2}">/.test(privacy));
  const { html: studies } = await get("/research/case-studies");
  check("/research/case-studies: ItemList JSON-LD of both studies", ldOf(studies).find((x) => x["@type"] === "ItemList")?.numberOfItems === 2);
  const { html: guide } = await get("/guides/manifest-v3-extension-security");
  check("guides end with Read next, as on the current site", decode(guide).includes("Read next"));
  const { html: icons } = await get("/scan");
  check("icons and web manifest from the current site",
    icons.includes('href="/_web/manifest.webmanifest"') && icons.includes("/_web/favicon-48x48.png"));
}

// 7. Sitemap index and robots
{
  const { res, html: index } = await get("/sitemap.xml");
  const children = [...index.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1]);
  check("/sitemap.xml is a sitemap index of pages, articles and app",
    res.status === 200 && /<sitemapindex/.test(index) &&
    JSON.stringify(children) === JSON.stringify(["pages", "articles", "app"].map((n) => `${SITE}/sitemaps/${n}.xml`)));
  const listed = [];
  for (const child of children) {
    const { res: r, html: xml } = await get(child.replace(SITE, ""));
    check(`${child.replace(SITE, "")} returns 200 urlset`, r.status === 200 && /<urlset/.test(xml));
    listed.push(...[...xml.matchAll(/<loc>([^<]+)<\/loc>/g)].map((m) => m[1].replace(SITE, "")));
  }
  const expected = [
    ...pages.map((p) => p.path).filter((p) => p !== "/careers/apply"),
    "/guides", "/research", "/research/case-studies", ...articles.map((a) => a.path),
    "/", "/scan", "/scan/upload", "/research/methodology",
  ].sort();
  check(`sitemap lists exactly the ${expected.length} published URLs`, JSON.stringify([...listed].sort()) === JSON.stringify(expected),
    listed.filter((u) => !expected.includes(u)).concat(expected.filter((u) => !listed.includes(u)).map((u) => `missing ${u}`)).join(", "));
  check("sitemap has no retired, noindex, embargoed or local URL",
    !listed.some((u) => /localhost|127\.0\.0\.1|extension-risk-score|careers\/apply/.test(u)));
  const { html: robots } = await get("/robots.txt");
  check("robots.txt: closes only this app's endpoints; points to the sitemap; leaves noindex and 410 pages crawlable",
    ["/api/drupal/", "/api/preview"].every((d) => robots.includes(`Disallow: ${d}`)) &&
    robots.includes(`Sitemap: ${SITE}/sitemap.xml`) && !/Disallow: \/(reports|scan|settings|auth|debug)/.test(robots));
  for (const [path, status, location] of [
    ["/blog/manifest-v3-extension-security", 301, "/guides/manifest-v3-extension-security"],
    ["/open-source/gsoc", 301, "/gsoc/ideas"],
    ["/gsoc/community", 301, "/community"],
    ["/extension-risk-score", 301, "/research/methodology"],
    ["/debug/theme", 410, null],
  ]) {
    const r = await fetch(BASE + path, { redirect: "manual" });
    const got = r.headers.get("location")?.replace(BASE, "") ?? null;
    check(`${path} -> ${status}${location ? ` ${location}` : ""} (routing manifest)`, r.status === status && got === location, `${r.status} ${got}`);
  }
  {
    const { res, html } = await get("/no-such-page-anywhere");
    // With LEGACY_ORIGIN set (local review), a path no site owns is answered by
    // the current site, as the edge router will do: its own 404, noindex.
    const viaLegacy = res.headers.get("server") === "uvicorn";
    check(viaLegacy ? "unknown path: the current site's 404, noindex (local front door)" : "unknown path: 404 status page in the site shell, noindex",
      viaLegacy
        ? res.status === 404 && res.headers.get("x-robots-tag") === "noindex"
        : res.status === 404 && attr(html, /<h1[^>]*>([\s\S]*?)<\/h1>/) === "This page doesn’t exist" &&
          /<meta name="robots" content="noindex/.test(html) && /<header[\s>]/.test(html) && html.includes('href="/scan"'));
    // The challenge hub stays on the current site; the front door must reach it.
    if (viaLegacy) {
      const hub = await get("/challenge");
      check("/challenge reaches the current site's hub through the local front door", hub.res.status === 200 && hub.res.headers.get("server") === "uvicorn");
    }
    const gone = await get("/debug/theme");
    check("410 page: styled, self-contained, noindex, links onward",
      gone.res.status === 410 && gone.res.headers.get("x-robots-tag") === "noindex" &&
      /<meta name="robots" content="noindex">/.test(gone.html) && /<style>/.test(gone.html) &&
      !/<link rel="stylesheet"|<script|src="http/.test(gone.html) && gone.html.includes("<h1>This page has been removed</h1>") &&
      gone.html.includes('href="/scan"'));
  }
  const preview = await fetch(BASE + "/api/preview?token=forged.token", { redirect: "manual" });
  check("/api/preview rejects a forged token (401, noindex)", preview.status === 401 && preview.headers.get("x-robots-tag") === "noindex", String(preview.status));
  const { res: missing } = await get("/sitemaps/drafts.xml");
  check("/sitemaps/<unknown>.xml returns 404", missing.status === 404, String(missing.status));
}

// 8. Scanner and extension reports
{
  const { res, html } = await get("/scan");
  check("/scan: 200, indexable, canonical /scan, one h1, scan field with a label",
    res.status === 200 && !/<meta name="robots" content="noindex/.test(html) &&
    attr(html, /<link rel="canonical" href="([^"]+)"/) === `${SITE}/scan` && count(html, /<h1[\s>]/g) === 1 &&
    /<input[^>]*id="scan-input"[^>]*role="combobox"/.test(html) && /<label[^>]*for="scan-input"/.test(html));
  const scanForm = html.match(/<form[\s\S]*?<\/form>/)?.[0] ?? "";
  check("/scan: the same light field as the homepage, with only its Scan button",
    scanForm.includes('placeholder="Search extension name or paste Store URL"') &&
    count(scanForm, /<button[\s>]/g) === 1 && !/Try the format|>Paste<|<kbd/.test(scanForm));
  if (process.env.SCAN_REPORTS) {
    const rows = [...html.matchAll(/<tr>[\s\S]*?<\/tr>/g)].map((m) => m[0]).filter((row) => row.includes("/scan/results/"));
    check("/scan: recent scans list, each row links to its report and shows a verdict",
      html.includes(">Recent scans</h2>") && rows.length > 0 &&
      rows.every((row) => /href="\/scan\/results\/[a-p]{32}"/.test(row) && /data-tone="(allow|review|block)">(Allowed|Needs review|Blocked)</.test(row)),
      `${rows.length} rows`);
  }
  const started = await get("/scan?url=abcdefghijklmnopabcdefghijklmnop");
  check("/scan?url=…: noindex, canonical stays /scan",
    /<meta name="robots" content="noindex/.test(started.html) && attr(started.html, /<link rel="canonical" href="([^"]+)"/) === `${SITE}/scan`);
  const moved = await fetch(BASE + "/scan/progress/abcdefghijklmnopabcdefghijklmnop", { redirect: "manual" });
  check("/scan/progress/<id> -> /scan/results/<id>",
    [301, 308].includes(moved.status) && moved.headers.get("location")?.endsWith("/scan/results/abcdefghijklmnopabcdefghijklmnop"));

  const reports = Object.fromEntries((process.env.SCAN_REPORTS ?? "").split(",").filter(Boolean).map((e) => e.split(":")));
  for (const [state, id] of Object.entries(reports)) {
    const path = `/scan/results/${id}`;
    const { res: r, html: h } = await get(path);
    const main = h.match(/<main[\s\S]*<\/main>/)?.[0] ?? "";
    const text = decode(main.replace(/<[^>]+>/g, " "));
    check(`${path} (${state}): 200, noindex, self canonical, one h1, verdict first`,
      r.status === 200 && /<meta name="robots" content="noindex/.test(h) && attr(h, /<link rel="canonical" href="([^"]+)"/) === `${SITE}${path}` &&
      count(main, /<h1[\s>]/g) === 1 && /Verdict<\/h2>\s*<p[^>]*>(Allowed|Needs review|Blocked)<\/p>/.test(main));
    check(`${path} (${state}): evidence & technical details with six tabs, PDF link, no score`,
      main.includes(">Evidence &amp; Technical Details</h2>") &&
      ["Permissions", "Manifest", "Code/SAST", "Network", "Governance", "Coverage"].every((t) => text.includes(t)) &&
      count(main, /role="tab"/g) >= 6 &&
      main.includes(`href="/api/scan/report/${id}"`) && !/score|\/\s*100\b|confidence/i.test(text));
    const summary = main.match(/data-report-view="summary"[\s\S]*?data-report-view="full"/)?.[0] ?? "";
    const summaryText = decode(summary.replace(/<[^>]+>/g, " "));
    check(`${path} (${state}): opens on the summary, with a switch to the full report`,
      /<input(?=[^>]*name="report-view")(?=[^>]*value="summary")(?=[^>]*checked)[^>]*>/.test(main) &&
      /<input(?=[^>]*name="report-view")(?=[^>]*value="full")[^>]*>/.test(main) &&
      main.includes('data-report-view="full"') && main.includes('id="full-report"') &&
      /id="summary-verdict"[^>]*>(Allowed|Needs review|Blocked)<\/h2>/.test(summary) &&
      summaryText.includes("What it could reach") && summaryText.includes("What you can do") && !/score|\/\s*100\b|confidence/i.test(summaryText));
    if (state === "assessed") {
      check(`${path}: summary shows the three checks and how much was analyzed`,
        ["What could the code do?", "What can it access?", "Does it match what the developer says?", "How much was analyzed"].every((t) => summaryText.includes(t)));
      check(`${path}: decision details, evidence behind the verdict and three layer dialogs`,
        text.includes("Decision details") && text.includes("Evidence behind this verdict") &&
        ["Security", "Privacy", "Governance"].every((t) => main.includes(`>${t}</h2>`)) && count(main, /<dialog/g) >= 3);
    }
    if (state === "older") {
      check(`${path}: older report says rescan needed and shows no assessments`, text.includes("Rescan needed") && !main.includes(">Assessments</h2>"));
      check(`${path}: older report's summary keeps the stored verdict beside "Rescan needed" and leaves out the checks`,
        summaryText.includes("Rescan needed") && !summaryText.includes("What the scan found"));
    }
  }
  if (Object.keys(reports).length) {
    const { res: r, html: h } = await get("/scan/results/abcdefghijklmnopabcdefghijklmnop");
    check("unknown report: 404, noindex", r.status === 404 && /<meta name="robots" content="noindex/.test(h), String(r.status));
  }
}

console.log(results.join("\n"));
console.log(`\n${results.length - failed}/${results.length} checks passed against ${BASE}`);
process.exit(failed ? 1 : 0);
