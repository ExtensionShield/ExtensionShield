import { afterEach, describe, expect, it, vi } from "vitest";
import manifest from "../edge/routing-manifest.json";
import { decide, normalizePath, type RoutingManifest } from "../edge/router";
import { ROUTE_GROUPS, type RouteGroup } from "../edge/routes.config";
import worker from "../edge/worker";

const M = manifest as RoutingManifest;
const allLive: RouteGroup[] = ROUTE_GROUPS.map((g) => ({ ...g, live: true }));
const allOff: RouteGroup[] = ROUTE_GROUPS.map((g) => ({ ...g, live: false }));

describe("routing manifest", () => {
  it("has the expected shape and no chains or off-origin targets", () => {
    expect(M.version).toBe(1);
    const sources = new Set(Object.keys(M.redirects));
    for (const [from, to] of Object.entries(M.redirects)) {
      expect(from, from).toMatch(/^\/[^?#]*$/);
      expect(to.startsWith("/") && !to.startsWith("//"), to).toBe(true);
      expect(sources.has(to), `${from} -> ${to} is a chain`).toBe(false);
    }
    expect(M.gone).toContain("/debug/theme");
  });
});

describe("every redirect rule", () => {
  for (const [from, to] of Object.entries(M.redirects)) {
    it(`${from} -> 301 ${to}`, () => {
      expect(decide(from, "", M)).toEqual({ kind: "redirect", status: 301, location: to });
      expect(decide(`${from}/`, "", M)).toEqual({ kind: "redirect", status: 301, location: to });
      expect(decide(from, "?utm_source=x&a=1", M)).toEqual({ kind: "redirect", status: 301, location: `${to}?utm_source=x&a=1` });
      // Still redirected with every group live: the rule wins over routing.
      expect(decide(from, "", M, allLive).kind).toBe("redirect");
    });
  }
});

describe("gone and noindex", () => {
  it("answers every gone path with 410", () => {
    for (const path of M.gone) {
      expect(decide(path, "", M)).toEqual({ kind: "gone", status: 410 });
      expect(decide(`${path}/`, "?x=1", M, allLive)).toEqual({ kind: "gone", status: 410 });
    }
  });

  it("marks noindex paths and everything below them, by path segment", () => {
    for (const path of ["/auth/callback", "/settings", "/scan/history", "/careers/apply", "/scan/results/abc/def", "/reports/1"]) {
      const d = decide(path, "", M, allOff);
      expect(d, path).toMatchObject({ kind: "origin", site: "legacy", noindex: true });
    }
    for (const path of ["/scan", "/scan/upload", "/settingsx", "/scanner/results-archive", "/careers", "/"]) {
      expect(decide(path, "", M), path).toMatchObject({ kind: "origin", noindex: false });
    }
  });
});

describe("route groups", () => {
  it("sends everything to the current site while no group is live", () => {
    const none = ROUTE_GROUPS.map((g) => ({ ...g, live: false }));
    for (const path of ["/", "/guides", "/guides/manifest-v3-extension-security", "/open-source", "/research/case-studies/honey", "/scan", "/sitemap.xml"]) {
      expect(decide(path, "", M, none), path).toMatchObject({ kind: "origin", site: "legacy" });
    }
  });

  it("ships with every group live; only the API stays on the current site", () => {
    expect(ROUTE_GROUPS.filter((g) => !g.live).map((g) => g.name)).toEqual([]);
    expect(decide("/api/recent", "", M)).toMatchObject({ kind: "origin", site: "legacy" });
    for (const path of ["/challenge", "/careers/apply", "/history", "/community", "/scan/upload", "/scan/history", "/settings", "/auth/callback"]) {
      expect(decide(path, "", M), path).toMatchObject({ kind: "origin", site: "next" });
    }
  });

  it("sends a live group's pages to Next.js, one group at a time", () => {
    const articles = ROUTE_GROUPS.map((g) => ({ ...g, live: g.name === "articles" }));
    expect(decide("/guides", "", M, articles)).toMatchObject({ site: "next", group: "articles" });
    expect(decide("/research/case-studies/honey", "", M, articles)).toMatchObject({ site: "next", group: "articles" });
    expect(decide("/open-source", "", M, articles)).toMatchObject({ site: "legacy" });
    expect(decide("/", "", M, articles)).toMatchObject({ site: "legacy" });
    // An address no group claims is Next.js's, so it gets the site's own 404.
    expect(decide("/guidesx", "", M, articles)).toMatchObject({ site: "next" });
  });

  it("gives a page inside a group its own switch", () => {
    const articles = ROUTE_GROUPS.map((g) => ({ ...g, live: g.name === "articles" }));
    expect(decide("/research/methodology", "", M, articles)).toMatchObject({ site: "legacy" });
    expect(decide("/research/methodology/", "", M, allLive)).toMatchObject({ site: "next", group: "methodology" });
    const methodology = ROUTE_GROUPS.map((g) => ({ ...g, live: g.name === "methodology" }));
    expect(decide("/research/methodology", "", M, methodology)).toMatchObject({ site: "next" });
    expect(decide("/research", "", M, methodology)).toMatchObject({ site: "legacy" });
  });

  it("keeps the community dashboard on the current site when open source cuts over", () => {
    const openSource = ROUTE_GROUPS.map((g) => ({ ...g, live: g.name === "open-source" }));
    expect(decide("/open-source", "", M, openSource)).toMatchObject({ site: "next", group: "open-source" });
    expect(decide("/community", "?tab=queue", M, openSource)).toMatchObject({ site: "legacy" });
    expect(decide("/community", "", M, allLive)).toMatchObject({ site: "next", group: "community" });
  });

  it("keeps the scan API on the current site", () => {
    for (const path of ["/api/recent", "/api/scan/results/x", "/api/careers/apply"]) {
      expect(decide(path, "", M, allLive), path).toMatchObject({ site: "legacy" });
    }
    // The inspector has its own switch inside /scan.
    const noUpload = ROUTE_GROUPS.map((g) => ({ ...g, live: g.name !== "upload" }));
    expect(decide("/scan/upload", "", M, noUpload)).toMatchObject({ site: "legacy" });
    expect(decide("/scan/upload", "", M, allLive)).toMatchObject({ site: "next", group: "upload" });
  });

  it("moves scan history and settings only with their own group", () => {
    const others = ROUTE_GROUPS.map((g) => ({ ...g, live: g.name !== "account" }));
    for (const path of ["/scan/history", "/scan/history/x", "/settings"]) {
      expect(decide(path, "", M, others), path).toMatchObject({ site: "legacy" });
      expect(decide(path, "", M, allLive), path).toMatchObject({ site: "next", group: "account" });
    }
  });

  it("sends the scanner and reports to Next.js only when the scan group is live", () => {
    const scan = ROUTE_GROUPS.map((g) => ({ ...g, live: g.name === "scan" }));
    for (const path of ["/scan", "/scan/results/abc", "/scan/progress/abc"]) {
      expect(decide(path, "", M, allOff), path).toMatchObject({ site: "legacy" });
      expect(decide(path, "", M, scan), path).toMatchObject({ site: "next", group: "scan" });
    }
    // Reports stay noindex on either site.
    expect(decide("/scan/results/abc", "", M, scan)).toMatchObject({ noindex: true });
    expect(decide("/scan/upload", "", M, scan)).toMatchObject({ site: "legacy" });
    expect(decide("/scanx", "", M, scan)).toMatchObject({ site: "next" });
  });

  it("serves the landing pages, careers, the form, the hub and one challenge edition from Next.js, each on its own switch", () => {
    const shipped = ROUTE_GROUPS;
    for (const path of ["/free-extension-scanner", "/glossary", "/careers", "/challenge/nexus-spring-2026", "/careers/apply", "/challenge"]) {
      expect(decide(path, "", M, shipped), path).toMatchObject({ site: "next" });
    }
    const none = ROUTE_GROUPS.map((g) => (["careers-apply", "challenge"].includes(g.name) ? { ...g, live: false } : g));
    for (const path of ["/careers/apply", "/challenge"]) {
      expect(decide(path, "", M, none), path).toMatchObject({ site: "legacy" });
    }
    const all = ROUTE_GROUPS.map((g) => ({ ...g, live: true }));
    expect(decide("/careers/apply", "", M, all)).toMatchObject({ site: "next", group: "careers-apply", noindex: true });
    expect(decide("/challenge", "", M, all)).toMatchObject({ site: "next", group: "challenge" });
    expect(decide("/challenge/nexus-spring-2026", "", M, all)).toMatchObject({ site: "next", group: "challenge-editions" });
  });

  it("homepage group matches only /", () => {
    const home = ROUTE_GROUPS.map((g) => ({ ...g, live: g.name === "homepage" }));
    expect(decide("/", "", M, home)).toMatchObject({ site: "next" });
    expect(decide("/about", "", M, home)).toMatchObject({ site: "legacy" });
  });

  it("sends addresses no group claims to Next.js and the API's to the API", () => {
    for (const groups of [ROUTE_GROUPS, allOff]) {
      for (const path of ["/no-such-page-anywhere", "/extension-shield-logo.svg", "/favicon-32x32.png", "/manifest.json", "/og.png", "/apix"]) {
        expect(decide(path, "", M, groups), path).toMatchObject({ kind: "origin", site: "next" });
      }
      for (const path of ["/api", "/api/recent", "/api/scan/trigger", "/health"]) {
        expect(decide(path, "", M, groups), path).toMatchObject({ kind: "origin", site: "legacy" });
      }
    }
    expect(decide("/no-such-page-anywhere", "", M)).not.toHaveProperty("group");
    expect(decide("/assets/index-abc123.js", "", M)).toMatchObject({ site: "next" });
    // The editorial endpoints under /api are Next.js's own.
    expect(decide("/api/preview", "?token=x", M)).toMatchObject({ site: "next" });
    expect(decide("/api/drupal/publish", "", M)).toMatchObject({ site: "next" });
  });

  it("always sends Next.js assets to Next.js", () => {
    expect(decide("/_next/static/chunks/a.js", "", M)).toMatchObject({ site: "next" });
    expect(decide("/_web/og.png", "", M)).toMatchObject({ site: "next" });
  });

  it("normalizes slashes", () => {
    expect(normalizePath("")).toBe("/");
    expect(normalizePath("//a//")).toBe("/a");
  });
});

describe("worker", () => {
  const env = { LEGACY_ORIGIN: "https://legacy.test", NEXT_ORIGIN: "https://next.test" };
  afterEach(() => vi.restoreAllMocks());

  it("routes editorial endpoints to Next.js with every public group off", async () => {
    const upstream = vi.spyOn(globalThis, "fetch").mockImplementation(async () => new Response(null, { status: 204 }));
    for (const path of ["/api/preview", "/api/preview/exit", "/api/drupal/publish"]) {
      await worker.fetch(new Request(`https://extensionshield.com${path}`), env);
      expect(upstream).toHaveBeenLastCalledWith(expect.objectContaining({ url: `https://next.test${path}` }), { redirect: "manual" });
    }
  });

  it("previews a page on the dedicated host, never indexed or cached, and ignores a forged preview header", async () => {
    const upstream = vi.spyOn(globalThis, "fetch").mockImplementation(async () => new Response(null, { status: 200 }));
    const previewEnv = { ...env, PREVIEW_HOST: "preview.test" };
    const path = "/community";
    const preview = await worker.fetch(new Request(`https://preview.test${path}`), previewEnv);
    expect(upstream).toHaveBeenLastCalledWith(expect.objectContaining({ url: `https://next.test${path}` }), { redirect: "manual" });
    expect((upstream.mock.lastCall?.[0] as Request).headers.get("x-es-preview-host")).toBe("preview.test");
    expect(preview.headers.get("x-robots-tag")).toBe("noindex");
    expect(preview.headers.get("cache-control")).toBe("private, no-store");
    await worker.fetch(new Request(`https://extensionshield.com${path}`, { headers: { "X-ES-Preview-Host": "preview.test" } }), previewEnv);
    expect(upstream).toHaveBeenLastCalledWith(expect.objectContaining({ url: `https://next.test${path}` }), { redirect: "manual" });
    expect((upstream.mock.lastCall?.[0] as Request).headers.has("x-es-preview-host")).toBe(false);
  });

  it("marks every response on the staging host noindex: both sites, redirects and 410s", async () => {
    vi.spyOn(globalThis, "fetch").mockImplementation(async () => new Response("ok", { status: 200 }));
    const stagingEnv = { ...env, STAGING_HOST: "staging.test" };
    for (const path of ["/", "/settings", "/guides/audit-crx-zip-before-release", "/open-source/gsoc", "/debug/theme"]) {
      const r = await worker.fetch(new Request(`https://staging.test${path}`), stagingEnv);
      expect(r.headers.get("x-robots-tag"), path).toBe("noindex");
      expect(r.headers.get("cache-control"), path).toBe("private, no-store");
    }
    const live = await worker.fetch(new Request("https://extensionshield.com/"), stagingEnv);
    expect(live.headers.get("x-robots-tag")).toBeNull();
    const unset = await worker.fetch(new Request("https://staging.test/"), env);
    expect(unset.headers.get("x-robots-tag")).toBeNull();
  });

  it("vouches for the visitor's address to the current site only, and only with the shared secret", async () => {
    const upstream = vi.spyOn(globalThis, "fetch").mockImplementation(async () => new Response(null, { status: 200 }));
    const sent = () => (upstream.mock.lastCall?.[0] as Request).headers;
    const secretEnv = { ...env, ES_EDGE_SECRET: "t".repeat(32) };
    const forged = { "X-ES-Edge-Auth": "guess", "X-ES-Visitor-IP": "198.51.100.9" };
    const visit = (path: string, headers: Record<string, string> = {}) =>
      new Request(`https://extensionshield.com${path}`, { headers: { "CF-Connecting-IP": "203.0.113.7", ...headers } });

    await worker.fetch(visit("/api/recent"), secretEnv);
    expect(sent().get("x-es-edge-auth")).toBe(secretEnv.ES_EDGE_SECRET);
    expect(sent().get("x-es-visitor-ip")).toBe("203.0.113.7");

    // A visitor's own copies are replaced, or dropped when there is nothing to vouch with.
    await worker.fetch(visit("/api/scan/trigger", forged), secretEnv);
    expect(sent().get("x-es-edge-auth")).toBe(secretEnv.ES_EDGE_SECRET);
    expect(sent().get("x-es-visitor-ip")).toBe("203.0.113.7");
    await worker.fetch(visit("/api/scan/trigger", forged), env);
    expect(sent().has("x-es-edge-auth")).toBe(false);
    expect(sent().has("x-es-visitor-ip")).toBe(false);
    await worker.fetch(new Request("https://extensionshield.com/api/recent", { headers: forged }), secretEnv);
    expect(sent().has("x-es-edge-auth")).toBe(false);
    expect(sent().has("x-es-visitor-ip")).toBe(false);

    // The Next.js site never receives the secret.
    await worker.fetch(visit("/guides", forged), secretEnv);
    expect(upstream).toHaveBeenLastCalledWith(expect.objectContaining({ url: "https://next.test/guides" }), { redirect: "manual" });
    expect(sent().has("x-es-edge-auth")).toBe(false);
    expect(sent().has("x-es-visitor-ip")).toBe(false);
  });

  it("answers 301 and 410 itself without calling an origin", async () => {
    const spy = vi.spyOn(globalThis, "fetch");
    const r = await worker.fetch(new Request("https://extensionshield.com/open-source/gsoc?ref=a"), env);
    expect(r.status).toBe(301);
    expect(r.headers.get("location")).toBe("/gsoc/ideas?ref=a");
    const g = await worker.fetch(new Request("https://extensionshield.com/debug/theme"), env);
    expect(g.status).toBe(410);
    expect(g.headers.get("x-robots-tag")).toBe("noindex");
    expect(spy).not.toHaveBeenCalled();
  });

  it("forwards other requests to the chosen origin with path, query and method", async () => {
    const spy = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("ok", { status: 200, headers: { "x-up": "1" } }));
    const r = await worker.fetch(new Request("https://extensionshield.com/settings?tab=a"), env);
    const sent = spy.mock.calls[0]![0] as Request;
    expect(sent.url).toBe("https://next.test/settings?tab=a");
    expect(r.headers.get("x-robots-tag")).toBe("noindex");
    expect(r.headers.get("x-es-origin")).toBe("next");
    expect(r.headers.get("x-up")).toBe("1");
  });

  it("passes an origin's own redirect through instead of following it", async () => {
    const spy = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(null, { status: 302, headers: { location: "/scan" } }));
    const r = await worker.fetch(new Request("https://extensionshield.com/scanner/results/abc"), env);
    expect((spy.mock.calls[0]![1] as RequestInit).redirect).toBe("manual");
    expect(r.status).toBe(302);
    expect(r.headers.get("x-robots-tag")).toBe("noindex");
  });

  it.each(["/scanner/progress/abc", "/scanner/results/abc"])("serves %s from Next.js, marked noindex", async (path) => {
    const spy = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response("ok", { status: 200 }));
    const r = await worker.fetch(new Request(`https://extensionshield.com${path}`), env);
    expect((spy.mock.calls[0]![0] as Request).url).toBe(`https://next.test${path}`);
    expect(r.status).toBe(200);
    expect(r.headers.get("x-robots-tag")).toBe("noindex");
  });

  describe("store icons", () => {
    const icon = `https://extensionshield.com/api/scan/icon/${"a".repeat(32)}`;
    const answer = (cacheControl: string, status = 200, source = "db_blob") => async () =>
      new Response("icon", { status, headers: { "Content-Type": "image/png", "Cache-Control": cacheControl, "X-Extension-Icon-Source": source, Age: "9", Date: "Thu, 01 Jan 2026 00:00:00 GMT" } });
    const setup = (upstream: () => Promise<Response>) => {
      const held = new Map<string, Response>();
      vi.stubGlobal("caches", { default: {
        match: async (key: string) => held.get(key)?.clone(),
        put: async (key: string, value: Response) => void held.set(key, value),
      } });
      const work: Promise<unknown>[] = [];
      const api = vi.spyOn(globalThis, "fetch").mockImplementation(upstream);
      const ask = async (url: string, init?: RequestInit, e: Parameters<typeof worker.fetch>[1] = env) => {
        const r = await worker.fetch(new Request(url, init), e, { waitUntil: (p) => void work.push(p) });
        await Promise.all(work);
        return r;
      };
      return { api, held, ask };
    };
    afterEach(() => vi.unstubAllGlobals());

    it("asks the API once, then answers from the kept copy, fresh for the browser", async () => {
      const { api, held, ask } = setup(answer("public, max-age=86400"));
      expect(await (await ask(icon)).text()).toBe("icon");
      const again = await ask(`${icon}?x=1`);
      expect(await again.text()).toBe("icon");
      expect(api).toHaveBeenCalledTimes(1);
      expect(again.headers.get("cache-control")).toBe("public, max-age=86400");
      expect([again.headers.get("age"), again.headers.get("date"), again.headers.get("content-type")]).toEqual([null, null, "image/png"]);
      expect(held.get(icon)?.headers.get("cache-control")).toBe("public, max-age=604800");
    });

    it("never keeps a placeholder, a file read during a scan, an error, an uploaded file's icon, another address or anything on staging", async () => {
      const shown = setup(answer("no-store, max-age=0"));
      await shown.ask(icon);
      expect(shown.held.size).toBe(0);
      vi.restoreAllMocks();
      const scanning = setup(answer("public, max-age=86400", 200, "filesystem"));
      await scanning.ask(icon);
      expect(scanning.held.size).toBe(0);
      vi.restoreAllMocks();
      const broken = setup(answer("public, max-age=86400", 500));
      await broken.ask(icon);
      expect(broken.held.size).toBe(0);
      vi.restoreAllMocks();
      const { held, ask } = setup(answer("public, max-age=86400"));
      await ask("https://extensionshield.com/api/scan/icon/0b8f8a52-3a0e-4c39-9f5e-0c6f0c8f3b11");
      await ask(`https://extensionshield.com/api/scan/results/${"a".repeat(32)}`);
      await ask(icon, { method: "HEAD" });
      await ask(icon.replace("extensionshield.com", "staging.test"), undefined, { ...env, STAGING_HOST: "staging.test" });
      expect(held.size).toBe(0);
    });
  });
});
