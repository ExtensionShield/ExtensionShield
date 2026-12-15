#!/usr/bin/env node
/**
 * Extract the Open Source pages and the case studies from the current site
 * into the published-content contract, for the fixture and the Drupal import.
 *
 * These pages are hand-written JSX on the current site, not article data, so
 * the extractor reads their prerendered HTML (frontend/dist/<path>/index.html,
 * produced by `npm run build` and the prerender step in the content checkout).
 * Only the paths listed in PAGES and CASE_STUDIES are read: nothing else, and
 * never an unpublished case study, can reach the fixture or Drupal.
 *
 * Usage: node scripts/extract-legacy.mjs [--check] [--bundle <file>]
 *   (no flag)        write src/content/fixtures/pages/*.json and the case
 *                    study fixtures in src/content/fixtures/articles/
 *   --check          exit 1 if the fixtures differ from a fresh extraction
 *   --bundle <file>  write the pages, with source ids and hashes, for
 *                    drupal/import.php
 */
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { contentRepo } from "./content-repo.mjs";
import { RETIRED_SCORE_WORDING } from "./export-fixture.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const fixtures = join(here, "..", "src", "content", "fixtures");

/* ---------- a small, strict HTML reader for prerendered React output ---------- */

const VOID = new Set(["area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"]);
const ENTITIES = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ", ldquo: "“", rdquo: "”", lsquo: "‘", rsquo: "’", mdash: "—", ndash: "–", middot: "·", hellip: "…" };
const decode = (s) =>
  s.replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, e) => {
    if (e[0] === "#") return String.fromCodePoint(e[1].toLowerCase() === "x" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10));
    return ENTITIES[e.toLowerCase()] ?? m;
  });

export function parseHtml(html) {
  const root = { tag: "#root", attrs: {}, children: [] };
  const stack = [root];
  const cleaned = html.replace(/<(script|style|svg|noscript)\b[\s\S]*?<\/\1>/gi, "").replace(/<!--[\s\S]*?-->/g, "");
  const re = /<(\/?)([a-zA-Z][a-zA-Z0-9-]*)((?:\s+[^\s=>/]+(?:\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+))?)*)\s*(\/?)>|([^<]+)/g;
  for (let m; (m = re.exec(cleaned)); ) {
    if (m[5] !== undefined) {
      stack.at(-1).children.push(decode(m[5]));
      continue;
    }
    const tag = m[2].toLowerCase();
    if (m[1]) {
      const at = stack.findLastIndex((n) => n.tag === tag);
      if (at > 0) stack.length = at;
      continue;
    }
    const attrs = {};
    for (const a of m[3].matchAll(/([^\s=>/]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?/g)) {
      attrs[a[1].toLowerCase()] = decode(a[2] ?? a[3] ?? a[4] ?? "");
    }
    const node = { tag, attrs, children: [] };
    stack.at(-1).children.push(node);
    if (!VOID.has(tag) && !m[4]) stack.push(node);
  }
  return root;
}

const isEl = (n) => typeof n === "object";
const hasClass = (n, c) => isEl(n) && (n.attrs.class ?? "").split(/\s+/).includes(c);
const kids = (n) => n.children.filter(isEl);
export function findAll(n, pred, out = []) {
  for (const c of kids(n)) {
    if (pred(c)) out.push(c);
    findAll(c, pred, out);
  }
  return out;
}
const find = (n, pred) => findAll(n, pred)[0];
const must = (n, pred, what) => find(n, pred) ?? fail(`missing ${what}`);
const byClass = (c) => (n) => hasClass(n, c);
const byTag = (t) => (n) => n.tag === t;
const raw = (n) => (typeof n === "string" ? n : n.children.map(raw).join(""));
const text = (n) => raw(n).replace(/\s+/g, " ").trim();
function fail(msg) {
  throw new Error(`extract-legacy: ${msg}`);
}

/** "Lead. rest" for list items that open with a bold lead-in. */
const leadText = (li) => text(li);
const sha256 = (v) => createHash("sha256").update(v).digest("hex");
const words = (v) => JSON.stringify(v).split(/\s+/).length;

function read(path) {
  const repo = contentRepo();
  const file = join(repo, "frontend", "dist", path.slice(1), "index.html");
  if (!existsSync(file)) fail(`${file} not found. Build and prerender ${repo}/frontend first.`);
  // Only pages the live sitemap lists: unpublished or embargoed work never qualifies.
  const sitemap = readFileSync(join(repo, "frontend", "public", "sitemap.xml"), "utf8");
  if (!sitemap.includes(`<loc>https://extensionshield.com${path}</loc>`)) fail(`${path} is not in the live sitemap`);
  const html = readFileSync(file, "utf8");
  const doc = parseHtml(html);
  // The page's own tags carry data-rh; the shell's defaults come first and lack it.
  const meta = (name) => findAll(doc, (n) => n.tag === "meta" && n.attrs.name === name).at(-1)?.attrs.content;
  const canonical = findAll(doc, (n) => n.tag === "link" && n.attrs.rel === "canonical").at(-1)?.attrs.href;
  if (canonical && canonical.replace(/\/$/, "") !== `https://extensionshield.com${path}`) fail(`${path}: canonical ${canonical}`);
  const ld = [...html.matchAll(/<script type="application\/ld\+json"[^>]*>([\s\S]*?)<\/script>/g)].flatMap((m) => {
    try {
      const v = JSON.parse(m[1]);
      return Array.isArray(v) ? v : [v];
    } catch {
      return [];
    }
  });
  // The page's own <title> (data-rh), without the site-name suffix the site adds back.
  const tabTitle = findAll(doc, (n) => n.tag === "title").at(-1);
  const searchTitle = tabTitle ? text(tabTitle).replace(/ \| ExtensionShield$/, "") : undefined;
  return { doc, description: meta("description") ?? fail(`${path}: no description`), searchTitle, ld };
}

/** Internal and external hrefs, normalized: same-site paths only, or http(s). */
function href(a) {
  const h = a.attrs.href ?? "";
  if (/^https?:\/\//.test(h)) return h.startsWith("https://extensionshield.com/") ? h.slice("https://extensionshield.com".length) : h;
  // Anchors on the old pages (such as /community#connect) do not exist on the new ones.
  if (h.startsWith("/") && !h.startsWith("//")) return h.replace(/#.*$/, "").replace(/(.)\/$/, "$1");
  fail(`unsupported link ${h}`);
}

/* ---------------------------------- pages ---------------------------------- */

/** Formatted text nodes (src/content/rich-text.ts) from inline markup. */
const INLINE_TAGS = { strong: "strong", b: "strong", em: "em", i: "em", code: "code" };
function richInline(n) {
  return n.children.flatMap((c) => {
    if (typeof c === "string") return c ? [c.replace(/\s+/g, " ")] : [];
    if (c.tag === "br") return [{ tag: "br" }];
    if (c.tag === "a") {
      const h = c.attrs.href ?? "";
      return [{ tag: "a", href: h.startsWith("mailto:") ? h : href(c), children: richInline(c) }];
    }
    if (INLINE_TAGS[c.tag]) return [{ tag: INLINE_TAGS[c.tag], children: richInline(c) }];
    fail(`<${c.tag}> inside text`);
  });
}
/** Trims the edges of a block's text, as the browser does. */
function trimmed(children) {
  const out = [...children];
  if (typeof out[0] === "string") out[0] = out[0].trimStart();
  if (typeof out.at(-1) === "string") out[out.length - 1] = out.at(-1).trimEnd();
  return out.filter((c) => c !== "");
}
const hasMarkup = (n) => kids(n).length > 0;

/**
 * Paragraphs, subheadings and lists inside a node, in document order. Text
 * with links or emphasis becomes formatted text; neighbours are merged.
 */
function blocksOf(n) {
  const blocks = kids(n).flatMap((c) => {
    if (c.tag === "p") {
      if (!text(c)) return [];
      return hasMarkup(c) ? [{ type: "rich", content: [{ tag: "p", children: trimmed(richInline(c)) }] }] : [{ type: "p", text: text(c) }];
    }
    if (c.tag === "h3") return [{ type: "h3", text: text(c) }];
    if (c.tag === "ul" || c.tag === "ol") {
      const items = findAll(c, byTag("li"));
      if (items.some(hasMarkup)) {
        return [{ type: "rich", content: [{ tag: c.tag, children: items.map((li) => ({ tag: "li", children: trimmed(richInline(li)) })) }] }];
      }
      return [{ type: "list", ...(c.tag === "ol" ? { ordered: true } : {}), items: items.map(text) }];
    }
    if (/^h[1-2]$/.test(c.tag) || c.tag === "button") return [];
    return blocksOf(c);
  });
  return blocks.reduce((out, b) => {
    const last = out.at(-1);
    if (b.type === "rich" && last?.type === "rich") last.content.push(...b.content);
    else out.push(b);
    return out;
  }, []);
}

/**
 * Images the extracted pages use, keyed by the current site's asset name.
 * Each is resized once into public/_web/img (see docs/asset-inventory.md).
 */
const IMAGES = { stanzin: { src: "/_web/img/stanzin-norzang.webp", width: 660, height: 880 } };
export const imageFile = (src) => join(here, "..", "public", src);
function image(img) {
  const name = (img.attrs.src ?? "").match(/^\/assets\/([a-z0-9-]+?)-[A-Za-z0-9_-]{8}\.\w+$/)?.[1];
  const known = IMAGES[name] ?? fail(`no web image for ${img.attrs.src}`);
  if (!existsSync(imageFile(known.src))) fail(`missing ${known.src}`);
  // A lossy WebP ("VP8 " chunk) keeps its size at bytes 26-29.
  const bytes = readFileSync(imageFile(known.src));
  if (bytes.toString("latin1", 8, 16) !== "WEBPVP8 ") fail(`${known.src}: expected a lossy WebP`);
  const size = [bytes.readUInt16LE(26) & 0x3fff, bytes.readUInt16LE(28) & 0x3fff];
  if (size[0] !== known.width || size[1] !== known.height) fail(`${known.src} is ${size.join("x")}, not ${known.width}x${known.height}`);
  return { ...known, alt: img.attrs.alt?.trim() || fail(`${img.attrs.src} has no alt text`) };
}

const MONTHS = ["january", "february", "march", "april", "may", "june", "july", "august", "september", "october", "november", "december"];
/** "Last updated: February 7, 2026" as 2026-02-07. */
function isoDate(line) {
  const m = line.match(/([A-Z][a-z]+) (\d{1,2}), (\d{4})/) ?? fail(`no date in "${line}"`);
  const month = MONTHS.indexOf(m[1].toLowerCase()) + 1 || fail(`unknown month ${m[1]}`);
  return `${m[3]}-${String(month).padStart(2, "0")}-${m[2].padStart(2, "0")}`;
}

const MODIFIED = "2026-12-12";

const PAGES = {
  "/open-source": (doc) => {
    const header = must(doc, byClass("open-source-header"), "header");
    const cards = findAll(must(doc, byClass("links-grid"), "links"), byClass("link-card")).map((a) => ({
      title: text(must(a, byTag("h3"), "card title")),
      text: text(must(a, byTag("p"), "card text")),
      href: href(a),
    }));
    const license = must(doc, byClass("license-section"), "license");
    return {
      eyebrow: text(must(header, byClass("oss-badge"), "badge")).replace(/^\W+/u, ""),
      title: text(must(header, byTag("h1"), "h1")),
      intro: [text(must(header, byTag("p"), "intro"))],
      sections: [
        { id: "get-involved", heading: "Get involved", blocks: [{ type: "cards", items: cards }] },
        { id: "license", heading: text(must(license, byTag("h3"), "license heading")), blocks: [{ type: "p", text: text(must(license, byTag("p"), "license")) }] },
      ],
      internalLinks: [],
    };
  },
  "/open-source/programs": (doc) => {
    const header = must(doc, byClass("open-source-programs-header"), "header");
    const cards = findAll(doc, byClass("program-card")).map((a) => ({
      title: text(must(a, byTag("h3"), "title")),
      text: text(must(a, byTag("p"), "text")),
      href: href(a),
    }));
    return {
      eyebrow: text(must(header, byClass("oss-badge"), "badge")).replace(/^\W+/u, ""),
      title: text(must(header, byTag("h1"), "h1")),
      intro: [text(must(header, byTag("p"), "intro"))],
      sections: [
        {
          id: "programs",
          heading: "Programs",
          blocks: [{ type: "cards", items: cards }, { type: "p", text: text(must(doc, byClass("programs-note"), "note")) }],
        },
      ],
      internalLinks: [{ label: "Join the community", href: "/community" }, { label: "Open source", href: "/open-source" }],
    };
  },
  "/contribute": (doc) => {
    const header = must(doc, byClass("contribute-header"), "header");
    const cards = findAll(doc, byClass("contribution-card")).map((a) => {
      const tag = find(a, byClass("card-tag"));
      return {
        title: text(must(a, byTag("h3"), "title")),
        text: text(must(a, byTag("p"), "text")),
        href: href(a),
        ...(tag ? { tag: text(tag) } : {}),
      };
    });
    return {
      title: text(must(header, byTag("h1"), "h1")),
      intro: [text(must(header, byClass("subtitle"), "subtitle"))],
      sections: [
        { id: "ways-to-contribute", heading: "Ways to contribute", blocks: [{ type: "cards", items: cards }] },
        { id: "contribute-code", heading: "Contribute code", blocks: [{ type: "p", text: text(must(doc, byClass("contribute-footer"), "footer")) }] },
      ],
      internalLinks: [{ label: "Open source", href: "/open-source" }, { label: "GSoC project ideas", href: "/gsoc/ideas" }],
    };
  },
  "/gsoc/ideas": (doc) => {
    const header = must(doc, byClass("gsoc-header"), "header");
    const ideas = findAll(doc, byClass("idea-card")).map((c) => ({
      title: text(must(c, byTag("h3"), "title")),
      text: text(must(c, byClass("idea-description"), "description")),
      tag: text(must(c, byClass("difficulty-badge"), "difficulty")),
      chips: findAll(c, byClass("skill-tag")).map(text),
      points: findAll(must(c, byClass("idea-goals"), "goals"), byTag("li")).map(text),
    }));
    const cta = must(doc, byClass("gsoc-cta"), "cta");
    return {
      eyebrow: text(must(header, byClass("gsoc-badge"), "badge")).replace(/^\W+/u, ""),
      title: text(must(header, byTag("h1"), "h1")),
      intro: [text(must(header, byClass("intro-text"), "intro")), text(must(header, byClass("sub-text"), "sub"))],
      sections: [
        { id: "project-ideas", heading: "Project ideas", blocks: [{ type: "cards", items: ideas }] },
        { id: "your-own-idea", heading: text(must(cta, byTag("h3"), "cta heading")), blocks: [{ type: "p", text: text(must(cta, byTag("p"), "cta text")) }] },
      ],
      internalLinks: findAll(cta, byTag("a")).map((a) => ({ label: text(a), href: href(a) })),
    };
  },
  "/about": (doc) => {
    const page = must(doc, byClass("about-us-content"), "content");
    const header = must(page, byClass("about-header"), "header");
    // GitHub and LinkedIn as cards, the email as a line; /open-source is a related link.
    const buttons = findAll(page, byClass("link-button"));
    const external = buttons
      .filter((a) => (a.attrs.href ?? "").startsWith("https://"))
      .map((a) => ({ title: text(a), text: a.attrs.href.replace(/^https:\/\/(www\.)?/, "").replace(/\/$/, ""), href: href(a) }));
    if (!external.length) fail("/about: no profile links");
    const email = buttons.find((a) => (a.attrs.href ?? "").startsWith("mailto:")) ?? fail("/about: no email link");
    const address = email.attrs.href.slice("mailto:".length);
    return {
      eyebrow: "About",
      title: text(must(header, byTag("h1"), "h1")),
      intro: findAll(header, byTag("p")).map(text),
      image: image(must(header, byTag("img"), "portrait")),
      sections: [
        ...findAll(page, byClass("story-section")).map((s) => {
          const heading = text(must(s, byTag("h2"), "story heading"));
          return { id: slugify(heading), heading, blocks: blocksOf(s) };
        }),
        {
          id: "links",
          heading: "Links",
          blocks: [
            { type: "cards", items: external },
            { type: "rich", content: [{ tag: "p", children: [`${text(email)}: `, { tag: "a", href: email.attrs.href, children: [address] }] }] },
          ],
        },
      ],
      internalLinks: [{ label: "Open source", href: "/open-source" }, { label: "How we decide", href: "/research/methodology" }],
    };
  },
  "/privacy-policy": (doc) => {
    const page = must(doc, byClass("privacy-policy-page"), "page");
    const header = must(page, byClass("page-header"), "header");
    const [intro, ...rest] = findAll(page, byClass("accordion-item")).map((card) => {
      const heading = text(must(card, byTag("h2"), "section title"));
      return { id: slugify(heading), heading, blocks: blocksOf(card) };
    });
    if (!intro || intro.heading !== "Introduction") fail("/privacy-policy: expected the Introduction first");
    return {
      title: text(must(header, byTag("h1"), "h1")),
      intro: intro.blocks.map((b) => (b.type === "p" ? b.text : fail("/privacy-policy: introduction is not plain text"))),
      dateModified: isoDate(text(must(header, byTag("p"), "last updated"))),
      sections: rest,
      internalLinks: [{ label: "About", href: "/about" }],
    };
  },
  "/community": (doc) => {
    const header = must(doc, byClass("ldb-header"), "header");
    return {
      eyebrow: text(must(header, byClass("ldb-eyebrow"), "eyebrow")),
      title: text(must(header, byTag("h1"), "h1")),
      intro: [text(must(header, byClass("ldb-tagline"), "tagline"))],
      // The "How this dashboard works" note is client-only on the current site;
      // its two lasting points are kept here. Review-queue copy stays in the app.
      sections: [
        {
          id: "how-it-works",
          heading: "How the community works",
          blocks: [
            {
              type: "list",
              items: [
                "Code contributors are the people who build ExtensionShield on GitHub, ranked by commits, live from the public repository.",
                "Community points and verified-review badges arrive with the karma-on-verify system. They will be shown here once they reflect real contributions.",
              ],
            },
          ],
        },
      ],
      internalLinks: [{ label: "Ways to contribute", href: "/contribute" }, { label: "Open source", href: "/open-source" }],
    };
  },
  "/free-extension-scanner": (doc) => landing(doc),
  "/is-this-chrome-extension-safe": (doc) => landing(doc, { "A simple 3-step checklist": "checklist" }),
  "/chrome-extension-permissions": (doc) => landing(doc),
  "/extension-security": (doc) => landing(doc),
  "/extension-governance": (doc) => landing(doc),
  "/glossary": (doc) => {
    const page = must(doc, byClass("glossary-page"), "page");
    const header = must(page, byClass("glossary-header"), "header");
    const terms = findAll(page, byClass("glossary-term")).map((t) => ({
      heading: text(must(t, byTag("h2"), "term")),
      definition: text(must(t, byClass("term-definition"), "definition")),
      related: findAll(t, byClass("related-link")).map(text),
    }));
    // The current site's anchors are the lowercased terms with spaces as
    // hyphens; the two with parentheses become plain kebab-case.
    const anchor = (term) => slugify(term);
    // Related links name a term by its short form ("MV3"), so match on the start.
    const target = (name) => terms.find((t) => t.heading.toLowerCase().startsWith(name.toLowerCase())) ?? fail(`/glossary: no term for ${name}`);
    const cta = must(page, byClass("glossary-cta"), "cta");
    return {
      title: text(must(header, byTag("h1"), "h1")),
      intro: [text(must(header, byTag("p"), "intro"))],
      sections: [
        ...terms.map((t) => ({
          id: anchor(t.heading),
          heading: t.heading,
          blocks: [
            { type: "p", text: t.definition },
            {
              type: "rich",
              content: [{
                tag: "p",
                children: [
                  "Related: ",
                  ...t.related.flatMap((r, i) => [...(i ? [", "] : []), { tag: "a", href: `/glossary#${anchor(target(r).heading)}`, children: [r] }]),
                ],
              }],
            },
          ],
        })),
        {
          id: "scan",
          heading: text(must(cta, byTag("h3"), "cta heading")),
          blocks: [{ type: "rich", content: [{ tag: "p", children: [text(must(cta, byTag("p"), "cta text")), " ", ...ctaLinks(cta)] }] }],
        },
      ],
      internalLinks: [{ label: "How we decide", href: "/research/methodology" }, { label: "Permissions explained", href: "/chrome-extension-permissions" }],
    };
  },
  "/careers": (doc, { description }) => {
    const page = must(doc, byClass("careers-page"), "page");
    const roles = must(page, (n) => n.attrs.id === "open-roles", "roles");
    const cards = findAll(roles, byClass("careers-role-card")).map((c) => {
      const title = text(must(c, byTag("h3"), "role"));
      return {
        title,
        text: text(must(c, byClass("careers-role-summary"), "summary")),
        chips: findAll(must(c, byClass("careers-role-meta"), "meta"), byTag("span")).map(text),
        // The current site's apply form preselects the role by this id.
        href: `/careers/apply?role=${slugify(title)}`,
      };
    });
    if (!cards.length) fail("/careers: no roles");
    return {
      title: text(must(page, byTag("h1"), "h1")),
      // The page has no intro; the first sentences of its description serve.
      intro: [description.replace(/ View open roles and apply\.$/, "")],
      // The date the role list was last reviewed on the current site (CareersPage.jsx).
      dateModified: "2026-08-01",
      sections: [{ id: "open-roles", heading: "Roles", blocks: [{ type: "cards", items: cards }] }],
      internalLinks: [{ label: "About", href: "/about" }, { label: "Open source", href: "/open-source" }],
    };
  },
  "/challenge/nexus-spring-2026": (doc) => {
    const page = must(doc, byClass("challenge-content"), "content");
    const lead = must(page, byClass("edition-lead"), "lead");
    const sections = findAll(page, byClass("challenge-section")).flatMap((sec) => {
      if (sec.attrs.id) {
        return [{ id: sec.attrs.id, heading: text(must(sec, byTag("h2"), "heading")), blocks: challengeBlocks(sec) }];
      }
      return findAll(sec, byClass("panel")).map((panel) => {
        const heading = text(must(panel, byClass("panel-title"), "panel title"));
        return { id: slugify(heading), heading, blocks: challengeBlocks(panel) };
      });
    });
    return {
      eyebrow: text(must(lead, byClass("edition-eyebrow"), "eyebrow")),
      title: text(must(lead, byTag("h1"), "h1")),
      intro: [text(must(lead, byClass("edition-lead-text"), "lead"))],
      sections,
      internalLinks: [
        { label: "All challenges", href: "/challenge" },
        ...findAll(must(lead, byClass("research-links"), "research links"), byTag("a")).map((a) => ({ label: text(a).replace(/\s*→$/, ""), href: href(a) })),
      ],
    };
  },
};


/* ------------------------------ landing pages ------------------------------ */

/** Links in a call-to-action row, as formatted text (same-page anchors are dropped). */
function ctaLinks(n) {
  return findAll(n, byTag("a"))
    .filter((a) => !(a.attrs.href ?? "").startsWith("#"))
    .flatMap((a, i) => [...(i ? [" · "] : []), { tag: "a", href: href(a), children: [text(a)] }]);
}

/**
 * The current site's landing pages share one layout (.compare-page): a header,
 * prose split by h2 (some inside <section>s), call-to-action rows, example
 * cards, and a list of related links. `ids` keeps anchors the page links to.
 */
function landing(doc, ids = {}) {
  const page = must(doc, byClass("compare-container"), "page");
  const header = must(page, byClass("compare-header"), "header");
  const prose = must(page, byClass("compare-prose"), "prose");
  const sections = [];
  const open = (h2, wrapper) => {
    const heading = text(h2);
    sections.push({ id: ids[heading] ?? h2.attrs.id ?? wrapper?.attrs.id ?? slugify(heading), heading, blocks: [] });
  };
  const add = (block) => (sections.at(-1) ?? fail("landing: content before the first heading")).blocks.push(block);
  const walk = (n) => {
    for (const c of kids(n)) {
      if (c.tag === "h2") open(c);
      else if (c.tag === "section") {
        const h2 = must(c, byTag("h2"), "section heading");
        open(h2, c);
        walk({ ...c, children: c.children.filter((x) => x !== h2) });
      } else if (hasClass(c, "compare-cta")) add({ type: "rich", content: [{ tag: "p", children: ctaLinks(c) }] });
      else if (hasClass(c, "hub-examples-grid")) {
        add({
          type: "cards",
          items: findAll(c, byTag("a")).map((a) => ({ title: text(must(a, byTag("h3"), "card title")), text: text(must(a, byTag("p"), "card text")), href: href(a) })),
        });
      } else if (["p", "h3", "ul", "ol"].includes(c.tag)) blocksOf({ children: [c] }).forEach(add);
      else walk(c);
    }
  };
  walk(prose);
  // Hero and closing call-to-action rows lead the related links, without repeats.
  const self = (a) => a.href === pageOf(doc);
  const links = [
    ...kids(page).filter((c) => hasClass(c, "compare-cta")).flatMap((c) => findAll(c, byTag("a"))),
    ...findAll(must(page, byClass("compare-links"), "related links"), byTag("a")),
  ]
    .map((a) => ({ label: text(a), href: href(a) }))
    .filter((l, i, all) => !self(l) && all.findIndex((x) => x.href === l.href) === i);
  return {
    title: text(must(header, byTag("h1"), "h1")),
    intro: findAll(header, byTag("p")).map(text),
    sections,
    internalLinks: links,
  };
}

/** The page's own path, from its canonical link. */
function pageOf(doc) {
  const link = find(doc, (n) => n.tag === "link" && n.attrs.rel === "canonical") ?? fail("no canonical link");
  return new URL(link.attrs.href).pathname.replace(/(.)\/$/, "$1");
}

/** The blocks of one challenge panel or section, in order. */
function challengeBlocks(n) {
  // An item is an icon or number beside a <b> title and its text.
  const item = (c, what) => {
    const body = must(c, (x) => kids(x).some((k) => k.tag === "b"), `${what} body`);
    const [title, rest] = [kids(body).find((k) => k.tag === "b"), kids(body).find((k) => k.tag === "p" || k.tag === "span")];
    return { title: text(title), text: text(rest ?? fail(`${what} has no text`)) };
  };
  return kids(n).flatMap((c) => {
    if (c.tag === "p") return [{ type: "p", text: text(c) }];
    if (hasClass(c, "steps-grid")) {
      return [{ type: "steps", items: findAll(c, byClass("step-card")).map((s) => ({ title: text(must(s, byTag("h4"), "step")), text: text(must(s, byTag("p"), "step text")) })) }];
    }
    if (hasClass(c, "mission-list")) return [{ type: "steps", items: findAll(c, byTag("li")).map((li) => item(li, "mission")) }];
    if (hasClass(c, "risk-list")) {
      return [{
        type: "table",
        columns: ["Verdict", "When"],
        rows: findAll(c, byClass("risk-body")).map((r) => {
          const rec = find(r, byClass("risk-rec"));
          return [text(must(r, byClass("risk-level"), "verdict")) + (rec ? `, and ${text(rec).toLowerCase()} it` : ""), text(must(r, byTag("p"), "verdict text"))];
        }),
      }];
    }
    if (["judges-grid", "features-grid", "enter-points"].some((k) => hasClass(c, k))) {
      return [{ type: "cards", items: kids(c).map((i) => item(i, "point")) }];
    }
    if (c.tag === "dl") {
      return [{ type: "table", columns: ["Detail", "Value"], rows: findAll(c, byClass("details-row")).map((r) => [text(must(r, byTag("dt"), "dt")), text(must(r, byTag("dd"), "dd"))]) }];
    }
    if (hasClass(c, "challenge-cta") || hasClass(c, "link-inline")) {
      const links = ctaLinks(hasClass(c, "link-inline") ? { children: [c] } : c);
      return links.length ? [{ type: "rich", content: [{ tag: "p", children: links }] }] : [];
    }
    // Headings become the section heading; the "Optional" tag goes with them.
    if (["h2", "h3"].includes(c.tag) || hasClass(c, "panel-head")) return [];
    fail(`challenge: unexpected <${c.tag} class="${c.attrs.class ?? ""}">`);
  });
}

/* ------------------------------- case studies ------------------------------- */

const CASE_STUDIES = ["honey", "fake-ad-blockers"];

const slugify = (s) => s.toLowerCase().replace(/&/g, "and").replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");

function caseStudy(slug) {
  const path = `/research/case-studies/${slug}`;
  const { doc, description, searchTitle, ld } = read(path);
  const content = must(doc, byClass("honey-content"), "content");
  const header = must(content, byClass("honey-header"), "header");
  const article = ld.find((x) => x["@type"] === "Article") ?? fail(`${path}: no Article JSON-LD`);
  const category = text(must(header, byClass("category-badge"), "category"));
  const sections = [
    {
      id: "at-a-glance",
      heading: "At a glance",
      blocks: [
        { type: "p", text: text(must(header, byClass("honey-subtitle"), "subtitle")) },
        {
          type: "stat",
          items: findAll(must(content, byClass("honey-stats"), "stats"), byClass("stat")).map((s) => ({
            value: text(must(s, byClass("stat-value"), "value")),
            label: text(must(s, byClass("stat-label"), "label")),
          })),
        },
        { type: "callout", variant: "note", title: "Scope", text: text(must(content, byClass("case-study-scope"), "scope")) },
      ],
    },
  ];
  let sources = [];
  for (const sec of kids(must(content, byClass("honey-article"), "article")).filter(byTag("section"))) {
    const heading = text(must(sec, byTag("h2"), "h2"));
    if (hasClass(sec, "case-study-sources")) {
      sources = findAll(sec, byTag("li")).map((li) => {
        const a = must(li, byTag("a"), "source link");
        const [publisher, date] = text(must(li, byClass("source-meta"), "source meta")).split(" · ");
        return { title: text(a), publisher, url: a.attrs.href, date };
      });
      continue;
    }
    const blocks = [];
    for (const el of kids(sec)) {
      if (el.tag === "p") blocks.push({ type: "p", text: text(el) });
      else if (hasClass(el, "findings-grid")) {
        blocks.push({
          type: "cards",
          items: findAll(el, byClass("finding-card")).map((c) => ({ title: text(must(c, byTag("h3"), "title")), text: text(must(c, byTag("p"), "text")) })),
        });
      } else if (el.tag === "ul") blocks.push({ type: "list", items: findAll(el, byTag("li")).map(leadText) });
      else if (el.tag !== "h2") fail(`${path}: unexpected <${el.tag}> in "${heading}"`);
    }
    sections.push({ id: slugify(heading), heading, blocks });
  }
  const cta = must(content, byClass("honey-cta"), "cta");
  // The closing call to action: its heading and line, then its links as related pages.
  const ctaHeading = text(must(cta, byTag("h3"), "cta heading"));
  sections.push({ id: slugify(ctaHeading), heading: ctaHeading, blocks: [{ type: "p", text: text(must(cta, byTag("p"), "cta text")) }] });
  const internalLinks = findAll(cta, byTag("a")).map((a) => ({ label: text(a), href: href(a) }));
  const out = {
    contractVersion: 1,
    id: `fixture:case-study:${slug}`,
    revisionId: "",
    status: "published",
    collection: "case-study",
    slug,
    path,
    title: text(must(header, byTag("h1"), "h1")),
    ...searchTitleOf(searchTitle, text(must(header, byTag("h1"), "h1"))),
    description,
    category,
    datePublished: article.datePublished,
    dateModified: article.dateModified,
    readingTimeMinutes: 0,
    keyFindings: [],
    sections,
    sources,
    faq: [],
    internalLinks,
  };
  out.readingTimeMinutes = Math.max(1, Math.round(words(out.sections) / 200));
  out.revisionId = `sha256:${sha256(JSON.stringify(out)).slice(0, 16)}`;
  return out;
}

/** Kept only when the search title differs from the headline. */
const searchTitleOf = (searchTitle, title) => (searchTitle && searchTitle !== title ? { searchTitle } : {});

function page(path) {
  const { doc, description, searchTitle } = read(path);
  const body = PAGES[path](doc, { description });
  const out = {
    contractVersion: 1,
    id: `fixture:page:${path}`,
    revisionId: "",
    status: "published",
    path,
    title: body.title,
    ...searchTitleOf(searchTitle, body.title),
    description,
    ...(body.eyebrow ? { eyebrow: body.eyebrow } : {}),
    intro: body.intro,
    ...(body.image ? { image: body.image } : {}),
    dateModified: body.dateModified ?? MODIFIED,
    sections: body.sections,
    internalLinks: body.internalLinks,
  };
  out.revisionId = `sha256:${sha256(JSON.stringify(out)).slice(0, 16)}`;
  return out;
}

function guard(item) {
  const hit = JSON.stringify(item).match(RETIRED_SCORE_WORDING);
  if (hit) fail(`${item.path}: retired score wording "${hit[0]}"`);
  return item;
}

export const extractPages = () => Object.keys(PAGES).map((p) => guard(page(p)));
export const extractCaseStudies = () => CASE_STUDIES.map((s) => guard(caseStudy(s)));

const strip = (item) => Object.fromEntries(Object.entries(item).filter(([k]) => !["id", "revisionId", "status", "contractVersion"].includes(k)));

/** Case studies as Drupal import records (merged into articles.json by export-fixture). */
export const caseStudyRecords = () =>
  extractCaseStudies().map((a) => {
    const content = strip(a);
    return { sourceId: `extensionshield:frontend/dist${a.path}`, sourceHash: sha256(JSON.stringify(content)), categoryKey: slugify(a.category), ...content };
  });

const pageFile = (path) => join(fixtures, "pages", `${path.slice(1).replace(/\//g, "--")}.json`);
const articleFile = (slug) => join(fixtures, "articles", `${slug}.json`);

function main() {
  const args = process.argv.slice(2);
  const at = args.indexOf("--bundle");
  if (at !== -1) {
    const file = args[at + 1] ?? fail("--bundle needs a file path");
    const pages = extractPages().map((p) => {
      const content = strip(p);
      return { sourceId: `extensionshield:frontend/dist${p.path}`, sourceHash: sha256(JSON.stringify(content)), ...content };
    });
    writeFileSync(file, JSON.stringify({ pages }, null, 2) + "\n");
    // The images the pages name, for the importer.
    const media = join(dirname(file), "media");
    mkdirSync(media, { recursive: true });
    for (const { image } of pages.filter((p) => p.image)) copyFileSync(imageFile(image.src), join(media, basename(image.src)));
    console.log(`wrote ${pages.length} pages from ${contentRepo()} to ${file}, images to ${media}`);
    return;
  }
  const check = args.includes("--check");
  const outputs = [
    ...extractPages().map((p) => [pageFile(p.path), p]),
    ...extractCaseStudies().map((a) => [articleFile(a.slug), a]),
  ];
  let drift = false;
  for (const [file, item] of outputs) {
    const json = JSON.stringify(item, null, 2) + "\n";
    if (check) {
      if (!existsSync(file) || readFileSync(file, "utf8") !== json) {
        console.error(`drift: ${item.path}`);
        drift = true;
      }
    } else {
      mkdirSync(dirname(file), { recursive: true });
      writeFileSync(file, json);
      console.log(`wrote ${file}`);
    }
  }
  if (drift) process.exit(1);
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    main();
  } catch (e) {
    console.error(e.message);
    process.exit(1);
  }
}
