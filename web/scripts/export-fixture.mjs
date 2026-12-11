#!/usr/bin/env node
/**
 * Export the approved guide fixture from the content that is already
 * published on extensionshield.com (frontend/src/data/articles at the
 * baseline commit), mapped onto the published-content contract.
 *
 * Only slugs in APPROVED are exported, and each must already be listed in the
 * live sitemap (frontend/public/sitemap.xml). This keeps unpublished or
 * embargoed material out of the fixture by construction.
 *
 * Usage: node scripts/export-fixture.mjs [--check]
 *   --check  exit 1 if the committed fixture differs from a fresh export
 */
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repo = join(here, "..", "..");
const fixturesDir = join(here, "..", "src", "content", "fixtures");

/** The one guide approved for the local pilot. */
export const APPROVED = ["audit-crx-zip-before-release"];
/** Commit the published content was taken from. */
export const BASELINE = "62283b4";

const kebab = (s) =>
  s
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "");

export async function exportGuide(slug) {
  const sitemap = readFileSync(join(repo, "frontend", "public", "sitemap.xml"), "utf8");
  if (!sitemap.includes(`<loc>https://extensionshield.com/guides/${slug}</loc>`)) {
    throw new Error(`${slug} is not in the live sitemap; refusing to export unpublished content`);
  }
  const mod = await import(pathToFileURL(join(repo, "frontend", "src", "data", "articles", `${slug}.js`)).href);
  const a = mod.default;
  if (a.slug !== slug || a.collection !== "guide") throw new Error(`${slug}: unexpected source shape`);

  return {
    contractVersion: 1,
    id: `fixture:guide:${slug}`,
    revisionId: `git:${BASELINE}:frontend/src/data/articles/${slug}.js`,
    status: "published",
    collection: "guide",
    slug,
    path: `/guides/${slug}`,
    title: a.title,
    description: a.description,
    category: a.category,
    topics: [kebab(a.category)],
    datePublished: a.datePublished,
    dateModified: a.dateModified || a.datePublished,
    ...(a.readingTime ? { readingTimeMinutes: a.readingTime } : {}),
    ...(a.author ? { author: a.author } : {}),
    keyFindings: a.keyFindings || [],
    sections: a.sections.map((s) => ({ id: s.id, heading: s.heading, blocks: s.blocks })),
    sources: a.sources || [],
    faq: a.faq || [],
    internalLinks: (a.internalLinks || []).map((l) => ({ label: l.label, href: l.to })),
  };
}

const outPath = (slug) => join(fixturesDir, "guides", `${slug}.json`);

async function main() {
  const check = process.argv.includes("--check");
  let drift = false;
  for (const slug of APPROVED) {
    const json = JSON.stringify(await exportGuide(slug), null, 2) + "\n";
    if (check) {
      const current = readFileSync(outPath(slug), "utf8");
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
