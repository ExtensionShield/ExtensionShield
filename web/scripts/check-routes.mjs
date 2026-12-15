#!/usr/bin/env node
/**
 * Checks a running site against edge/routing-manifest.json: every retired URL
 * answers 301 to its target (query string kept) and every removed page 410.
 * Read-only GET requests, one per rule.
 *
 *   node scripts/check-routes.mjs https://extensionshield.com
 *   node scripts/check-routes.mjs https://<staging host> --staging
 *
 * Run it on the current site after the routing rules are deployed there, and
 * through the staging edge, before attaching the Worker to the live zone.
 * --staging also requires noindex and no-store on every answer.
 */
import { readFileSync } from "node:fs";

const args = process.argv.slice(2);
const base = args.find((a) => !a.startsWith("--"))?.replace(/\/+$/, "");
const staging = args.includes("--staging");
if (!base) {
  console.error("Usage: node scripts/check-routes.mjs <origin> [--staging]");
  process.exit(2);
}
const manifest = JSON.parse(readFileSync(new URL("../edge/routing-manifest.json", import.meta.url), "utf8"));

const failures = [];
const probe = async (path, expectStatus, expectLocation) => {
  const res = await fetch(base + path, { redirect: "manual", headers: { "user-agent": "extensionshield-route-check" } });
  const location = res.headers.get("location") ?? "";
  const got = location ? new URL(location, base + "/") : null;
  const want = expectLocation ? new URL(expectLocation, base + "/") : null;
  const problems = [];
  if (res.status !== expectStatus) problems.push(`status ${res.status}, expected ${expectStatus}`);
  if (want && got?.href !== want.href) problems.push(`location ${location || "(none)"}, expected ${expectLocation}`);
  if (staging && !/noindex/.test(res.headers.get("x-robots-tag") ?? "")) problems.push("no X-Robots-Tag noindex");
  if (staging && !/no-store/.test(res.headers.get("cache-control") ?? "")) problems.push("cacheable");
  if (problems.length) failures.push(`${path}: ${problems.join("; ")}`);
};

const redirects = Object.entries(manifest.redirects);
for (const [from, to] of redirects) await probe(`${from}?route-check=1`, 301, `${to}?route-check=1`);
for (const path of manifest.gone) await probe(path, 410, null);

console.log(`${base}: ${redirects.length + manifest.gone.length - failures.length}/${redirects.length + manifest.gone.length} rules answered as the manifest says${staging ? ", all noindex and no-store" : ""}.`);
for (const f of failures) console.log(`  FAIL ${f}`);
process.exit(failures.length ? 1 : 0);
