/**
 * The current site (frontend/) keeps a route entry for every page that moved
 * here, marked `moved: true` and rendered by MovedPage, which hands the
 * visitor over with a full page load. The edge Worker decides who serves an
 * address, so the two must agree: a moved page the Worker still sends to the
 * current site would show "This page has moved" forever, and a page the
 * Worker sends here but the current site still renders would be served by
 * the old code whenever the visitor arrives through one of its links.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import manifest from "../edge/routing-manifest.json";
import { decide, type RoutingManifest } from "../edge/router";
// @ts-expect-error -- plain ESM script without type declarations
import { contentRepo } from "../scripts/content-repo.mjs";

const source = readFileSync(join(contentRepo() as string, "frontend", "src", "routes", "routes.jsx"), "utf8");

/** Every literal route in routes.jsx, with whether it is marked moved. */
const viteRoutes = [...source.matchAll(/\n {4}path: "([^"]+)",\n((?: {4}[^\n]*\n)*?) {2}\}/g)].map(([, path = "", body = ""]) => ({
  path,
  moved: /^ {4}moved: true,?$/m.test(body),
  movedPage: /element: <MovedPage \/>/.test(body),
}));

const sample = (path: string) => path.replace(/:[^/]+/g, "x1");
const servedHere = (path: string) => {
  const d = decide(sample(path), "", manifest as RoutingManifest);
  return d.kind === "origin" && d.site === "next";
};

describe("pages that moved from the current site", () => {
  it("finds the route table", () => {
    expect(viteRoutes.length).toBeGreaterThan(30);
    expect(viteRoutes.filter((r) => r.moved).length).toBeGreaterThan(20);
  });

  it("marks exactly the pages the Worker sends here as moved", () => {
    const wrong = viteRoutes.filter((r) => r.path !== "*" && r.moved !== servedHere(r.path)).map((r) => r.path);
    expect(wrong).toEqual([]);
  });

  it("renders every moved page with MovedPage and nothing else with it", () => {
    for (const r of viteRoutes) expect(r.movedPage, r.path).toBe(r.moved);
  });

  it("keeps sign-in, uploads, history and the community on the current site", () => {
    for (const path of ["/community", "/scan/upload", "/scan/history", "/settings", "/auth/callback", "/challenge", "/careers/apply"]) {
      const route = viteRoutes.find((r) => r.path === path);
      expect(route?.moved, path).toBe(false);
    }
  });
});
