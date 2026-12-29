#!/usr/bin/env node
/**
 * Bundle the Basic pages and the case studies for drupal/import.php.
 *
 * Their published copy is the committed fixture (src/content/fixtures/pages/
 * and the case studies in src/content/fixtures/articles/). It was extracted
 * from the current site's prerendered pages before those pages moved here, so
 * the source ids keep the address they were extracted from: the importer
 * matches on them, and changing them would duplicate entries in Drupal.
 *
 * Usage: node scripts/bundle-pages.mjs --bundle <file>
 *   writes the pages, with source ids and hashes, and copies the images they
 *   name into <dir of file>/media
 */
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { RETIRED_SCORE_WORDING } from "./export-fixture.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const fixtures = join(here, "..", "src", "content", "fixtures");

/** Only these reach Drupal: nothing else, and never an unpublished case study. */
export const PAGES = [
  "/open-source",
  "/open-source/programs",
  "/contribute",
  "/gsoc/ideas",
  "/about",
  "/privacy-policy",
  "/terms",
  "/community",
  "/free-extension-scanner",
  "/is-this-chrome-extension-safe",
  "/chrome-extension-permissions",
  "/extension-security",
  "/extension-governance",
  "/glossary",
  "/careers",
  "/challenge/nexus-spring-2026",
  "/challenge",
  "/careers/apply",
];
export const CASE_STUDIES = ["honey", "fake-ad-blockers"];

function fail(msg) {
  throw new Error(`bundle-pages: ${msg}`);
}

const sha256 = (v) => createHash("sha256").update(v).digest("hex");
const slugify = (s) => s.toLowerCase().replace(/&/g, "and").replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "");
export const imageFile = (src) => join(here, "..", "public", src);

const pageFile = (path) => join(fixtures, "pages", `${path.slice(1).replace(/\//g, "--")}.json`);
const articleFile = (slug) => join(fixtures, "articles", `${slug}.json`);

function read(file) {
  if (!existsSync(file)) fail(`${file} not found`);
  const item = JSON.parse(readFileSync(file, "utf8"));
  const hit = JSON.stringify(item).match(RETIRED_SCORE_WORDING);
  if (hit) fail(`${item.path}: retired score wording "${hit[0]}"`);
  return item;
}

/** The record as published, without the fields the importer assigns itself. */
const strip = (item) => Object.fromEntries(Object.entries(item).filter(([k]) => !["id", "revisionId", "status", "contractVersion"].includes(k)));
const sourceId = (path) => `extensionshield:frontend/dist${path}`;

export const pageRecords = () =>
  PAGES.map((path) => {
    const content = strip(read(pageFile(path)));
    if (content.path !== path) fail(`${pageFile(path)} is for ${content.path}, not ${path}`);
    return { sourceId: sourceId(path), sourceHash: sha256(JSON.stringify(content)), ...content };
  });

/** Case studies as Drupal import records (merged into articles.json by export-fixture). */
export const caseStudyRecords = () =>
  CASE_STUDIES.map((slug) => {
    const content = strip(read(articleFile(slug)));
    return { sourceId: sourceId(content.path), sourceHash: sha256(JSON.stringify(content)), categoryKey: slugify(content.category), ...content };
  });

function main() {
  const args = process.argv.slice(2);
  const at = args.indexOf("--bundle");
  const file = at === -1 ? fail("usage: bundle-pages.mjs --bundle <file>") : (args[at + 1] ?? fail("--bundle needs a file path"));
  const pages = pageRecords();
  writeFileSync(file, JSON.stringify({ pages }, null, 2) + "\n");
  const media = join(dirname(file), "media");
  mkdirSync(media, { recursive: true });
  for (const { image } of pages.filter((p) => p.image)) {
    if (!existsSync(imageFile(image.src))) fail(`missing ${image.src}`);
    copyFileSync(imageFile(image.src), join(media, basename(image.src)));
  }
  console.log(`wrote ${pages.length} pages to ${file}, images to ${media}`);
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    main();
  } catch (e) {
    console.error(e.message);
    process.exit(1);
  }
}
