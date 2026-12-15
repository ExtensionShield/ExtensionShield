#!/usr/bin/env node
/**
 * Writes the routing manifest (redirects, gone and noindex paths) from
 * content/routing/redirects.js into edge/, where the Worker and the Next.js
 * proxy import it. redirects.js stays the only place rules are edited; the
 * current site imports the same file.
 *
 *   node scripts/sync-routing-manifest.mjs [path/to/routing-manifest.json]
 *   node scripts/sync-routing-manifest.mjs --check [path]   # fail on drift
 *
 * With a path (or $ROUTING_MANIFEST_SOURCE), a manifest JSON file is read
 * instead, for example one from another checkout.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { contentRepo } from "./content-repo.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const check = args.includes("--check");
const file = args.find((a) => !a.startsWith("--")) ?? process.env.ROUTING_MANIFEST_SOURCE;
const rules = join(contentRepo(), "web/content/routing/redirects.js");
const source = file ? resolve(file) : rules;
const target = join(here, "../edge/routing-manifest.json");

const data = file
  ? JSON.parse(readFileSync(source, "utf8"))
  : (await import(pathToFileURL(rules).href)).ROUTING_MANIFEST;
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
