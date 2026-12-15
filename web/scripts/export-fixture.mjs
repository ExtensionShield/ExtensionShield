#!/usr/bin/env node
/**
 * Export the approved article fixtures from the articles published on
 * extensionshield.com (web/content/articles), mapped onto the
 * published-content contract. The same export feeds the Drupal import.
 *
 * Only slugs in APPROVED are exported, and each must already be listed in the
 * article registry (web/content/articles/index.js), which holds only
 * published articles. This keeps unpublished or embargoed material out of the
 * fixture by construction. Any retired score
 * wording (a 0-100 score, score statistics, the weighted formula) fails the
 * export, so neither the fixture nor Drupal can receive it.
 *
 * Source checkout: CONTENT_REPO (a checkout of the main repository) if set,
 * else this repository.
 *
 * Usage: node scripts/export-fixture.mjs [--check] [--bundle <file>]
 *   --check          exit 1 if the committed fixtures differ from a fresh export
 *   --bundle <file>  write every article, with its source id and hash, as one
 *                    JSON file for the Drupal import (drupal/import.php).
 *                    The case studies from scripts/bundle-pages.mjs are added.
 */
import { createHash } from "node:crypto";
import { existsSync, readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { contentRepo } from "./content-repo.mjs";
import { caseStudyRecords } from "./bundle-pages.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const fixturesDir = join(here, "..", "src", "content", "fixtures", "articles");


/** The articles approved for the pilot: every live guide and research article. */
export const APPROVED = [
  "audit-crx-zip-before-release",
  "browser-extension-supply-chain-attacks",
  "can-chrome-extensions-steal-data",
  "chrome-extension-allowlist-policy",
  "manifest-v3-extension-security",
  "chrome-extension-risk-patterns-2026",
  "chrome-web-store-ratings-do-not-prove-extension-safety",
];

export const COLLECTION_PATHS = { guide: "guides", research: "research" };

/** Wording ExtensionShield no longer publishes: it gives verdicts, not scores. */
export const RETIRED_SCORE_WORDING =
  /0\s*[–-]\s*100|\b\d{1,3}\s*\/\s*100\b|\b(security|risk|privacy|governance) score|scored? (below|above)|median score|mean score|34\s*\/\s*33\s*\/\s*33|\br\s*=\s*-?0\.\d|calibrated|\/extension-risk-score/i;

const kebab = (s) =>
  s
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");

const sha256 = (value) => createHash("sha256").update(value).digest("hex");

async function load(slug) {
  const repo = contentRepo();
  const dir = join(repo, "web", "content", "articles");
  const file = join(dir, `${slug}.js`);
  const source = readFileSync(file, "utf8");
  const a = (await import(pathToFileURL(file).href)).default;
  if (a.slug !== slug || !(a.collection in COLLECTION_PATHS)) throw new Error(`${slug}: unexpected source shape`);
  const path = `/${COLLECTION_PATHS[a.collection]}/${slug}`;
  const registry = readFileSync(join(dir, "index.js"), "utf8");
  if (!registry.includes(`from "./${slug}";`)) {
    throw new Error(`${slug} is not in the article registry; refusing to export unpublished content`);
  }
  return { a, path, source };
}

export async function exportArticle(slug) {
  const { a, path, source } = await load(slug);
  const article = {
    contractVersion: 1,
    id: `fixture:${a.collection}:${slug}`,
    revisionId: `sha256:${sha256(source).slice(0, 16)}`,
    status: "published",
    collection: a.collection,
    slug,
    path,
    title: a.title,
    description: a.description,
    category: a.category,
    datePublished: a.datePublished,
    dateModified: a.dateModified || a.datePublished,
    ...(a.readingTime ? { readingTimeMinutes: a.readingTime } : {}),
    ...(a.author ? { author: a.author } : {}),
    keyFindings: a.keyFindings || [],
    sections: a.sections.map(({ id, heading, blocks }) => ({
      id,
      // Use the cited paper's title in the pilot while the legacy heading is still live.
      heading: slug === "chrome-web-store-ratings-do-not-prove-extension-safety" &&
        id === "independent-research" && heading === "What the largest study of ratings found"
        ? "What is in the Chrome Web Store?"
        : heading,
      blocks,
    })),
    sources: a.sources || [],
    faq: a.faq || [],
    internalLinks: (a.internalLinks || []).map((l) => ({ label: l.label, href: l.to })),
  };
  const hit = JSON.stringify(article).match(RETIRED_SCORE_WORDING);
  if (hit) throw new Error(`${slug}: retired score wording "${hit[0]}"; fix the source copy first`);
  return article;
}

/** One article for the Drupal import: the contract payload plus its stable source id. */
export async function importRecord(slug) {
  const article = await exportArticle(slug);
  // Drupal assigns its own id, revision and status.
  const content = Object.fromEntries(
    Object.entries(article).filter(([key]) => !["id", "revisionId", "status", "contractVersion"].includes(key)),
  );
  return {
    // A stable id that Drupal's import matches on. It keeps the articles' old
    // path so re-imports update the same nodes.
    sourceId: `extensionshield:frontend/src/data/articles/${slug}`,
    sourceHash: sha256(JSON.stringify(content)),
    categoryKey: kebab(article.category),
    ...content,
  };
}

const outPath = (slug) => join(fixturesDir, `${slug}.json`);

async function main() {
  const args = process.argv.slice(2);
  const bundleAt = args.indexOf("--bundle");
  if (bundleAt !== -1) {
    const file = args[bundleAt + 1];
    if (!file) throw new Error("--bundle needs a file path");
    const articles = [];
    for (const slug of APPROVED) articles.push(await importRecord(slug));
    articles.push(...caseStudyRecords());
    writeFileSync(file, JSON.stringify({ articles }, null, 2) + "\n");
    console.log(`wrote ${articles.length} articles from ${contentRepo()} to ${file}`);
    return;
  }

  const check = args.includes("--check");
  let drift = false;
  for (const slug of APPROVED) {
    const json = JSON.stringify(await exportArticle(slug), null, 2) + "\n";
    if (check) {
      const current = existsSync(outPath(slug)) ? readFileSync(outPath(slug), "utf8") : "";
      if (current !== json) {
        console.error(`drift: ${slug} fixture differs from the published source`);
        drift = true;
      }
    } else {
      mkdirSync(dirname(outPath(slug)), { recursive: true });
      writeFileSync(outPath(slug), json);
      console.log(`wrote ${outPath(slug)}`);
    }
  }
  if (drift) process.exit(1);
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((e) => {
    console.error(e.message);
    process.exit(1);
  });
}
