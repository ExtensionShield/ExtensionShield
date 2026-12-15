#!/usr/bin/env node
/**
 * Copies the routing manifest that the current site generates
 * (frontend/public/routing-manifest.json, built from
 * frontend/src/routes/redirects.js) into edge/, where the Worker and the
 * Next.js proxy import it. redirects.js stays the only place rules are edited.
 *
 *   node scripts/sync-routing-manifest.mjs [path/to/routing-manifest.json]
 *   node scripts/sync-routing-manifest.mjs --check [path]   # fail on drift
 *
 * Default source: frontend/public/routing-manifest.json in the content
 * checkout (scripts/content-repo.mjs), or $ROUTING_MANIFEST_SOURCE.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { contentRepo } from "./content-repo.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const check = args.includes("--check");
const source = resolve(args.find((a) => !a.startsWith("--")) ?? process.env.ROUTING_MANIFEST_SOURCE ?? join(contentRepo(), "frontend/public/routing-manifest.json"));
const target = join(here, "../edge/routing-manifest.json");

const data = JSON.parse(readFileSync(source, "utf8"));
if (data.version !== 1 || typeof data.redirects !== "object" || !Array.isArray(data.gone) || !Array.isArray(data.noindex)) {
  console.error(`Not a version 1 routing manifest: ${source}`);
  process.exit(1);
}
const next = JSON.stringify(data, null, 2) + "\n";
let current = "";
try { current = readFileSync(target, "utf8"); } catch {}
if (check) {
  if (current !== next) { console.error(`edge/routing-manifest.json is out of date with ${source}`); process.exit(1); }
  console.log(`edge/routing-manifest.json matches ${source}`);
} else {
  writeFileSync(target, next);
  console.log(`Wrote edge/routing-manifest.json (${Object.keys(data.redirects).length} redirects, ${data.gone.length} gone, ${data.noindex.length} noindex) from ${source}`);
}
