/**
 * The routing decision shared by the Cloudflare Worker (worker.ts) and the
 * Next.js proxy (../proxy.ts). Pure: no network, so every rule can be tested.
 *
 * Order matters and matches FastAPI's serve_spa:
 *   1. 301 for retired URLs (query string kept)
 *   2. 410 for removed pages
 *   3. otherwise pick the site, and mark noindex paths: LEGACY_ORIGIN for /api
 *      and the former site's /assets,
 *      the current site for a group that is switched off, Next.js for the rest
 *      (every page, and any address no site has, which gets its 404 page)
 */
import { LEGACY_PREFIXES, NEXT_ONLY_PREFIXES, ROUTE_GROUPS, type RouteGroup } from "./routes.config";

export type RoutingManifest = {
  version: number;
  redirects: Record<string, string>;
  gone: string[];
  noindex: string[];
};

export type Decision =
  | { kind: "redirect"; status: 301; location: string }
  | { kind: "gone"; status: 410 }
  | { kind: "origin"; site: "next" | "legacy"; noindex: boolean; group?: string };

/** "/a/b/" and "a/b" both become "/a/b"; "/" stays "/". */
export function normalizePath(path: string): string {
  const trimmed = path.replace(/^\/+|\/+$/g, "");
  return trimmed ? `/${trimmed}` : "/";
}

function under(path: string, prefix: string): boolean {
  if (prefix === "/") return path === "/";
  return path === prefix || path.startsWith(`${prefix}/`);
}

/** Only site-relative targets, never off-origin (same rule as FastAPI). */
function safeTarget(target: string | undefined): target is string {
  return typeof target === "string" && target.startsWith("/") && !target.startsWith("//");
}

export function decide(
  pathname: string,
  search: string,
  manifest: RoutingManifest,
  groups: RouteGroup[] = ROUTE_GROUPS,
): Decision {
  const path = normalizePath(pathname);

  const target = Object.prototype.hasOwnProperty.call(manifest.redirects, path) ? manifest.redirects[path] : undefined;
  if (path !== "/" && safeTarget(target)) {
    const query = search.startsWith("?") ? search.slice(1) : search;
    return { kind: "redirect", status: 301, location: query ? `${target}?${query}` : target };
  }

  if (manifest.gone.some((g) => normalizePath(g) === path)) {
    return { kind: "gone", status: 410 };
  }

  const noindex = manifest.noindex.some((p) => under(path, normalizePath(p)));

  if (NEXT_ONLY_PREFIXES.some((p) => under(path, p))) {
    return { kind: "origin", site: "next", noindex: false };
  }
  if (LEGACY_PREFIXES.some((p) => under(path, p))) {
    return { kind: "origin", site: "legacy", noindex };
  }
  // The most specific group decides, so a page can have its own switch
  // inside a broader group (/research/methodology inside /research).
  let match: { group: RouteGroup; length: number } | undefined;
  for (const group of groups) {
    if (group.except?.some((p) => under(path, normalizePath(p)))) continue;
    for (const p of group.paths.map(normalizePath)) {
      if (under(path, p) && (!match || p.length > match.length)) match = { group, length: p.length };
    }
  }
  if (match && !match.group.live) return { kind: "origin", site: "legacy", noindex };
  return { kind: "origin", site: "next", noindex, ...(match ? { group: match.group.name } : {}) };
}

/**
 * The 410 page. Self-contained (inline styles and logo, no requests) because
 * the Worker sends it without reaching either site. Colors are the site's
 * tokens; every text pair passes WCAG AA. Mirrors components/status/StatusPage.
 */
export const GONE_HTML = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex">
<title>Page removed | ExtensionShield</title>
<link rel="icon" href="/_web/favicon-48x48.png" type="image/png">
<style>
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;flex-direction:column;background:#fff;color:#17201c;font:400 1rem/1.6 "DM Sans",system-ui,-apple-system,"Segoe UI",sans-serif}
header{border-bottom:1px solid rgba(70, 82, 76,.16)}
header a{display:inline-flex;align-items:center;gap:.5rem;padding:1rem clamp(1.25rem,4vw,2.5rem);color:#17201c;font-weight:700;text-decoration:none}
main{flex:1;width:min(100% - 2.5rem,40rem);margin:0 auto;padding:clamp(4rem,14vh,9rem) 0;text-align:center}
.code{margin:0 0 .75rem;color:#15803d;font:500 .8125rem/1.4 ui-monospace,"JetBrains Mono",monospace;letter-spacing:.08em}
h1{margin:0;font-size:clamp(2rem,5vw,2.75rem);line-height:1.1;letter-spacing:-.02em}
p.text{margin:1rem 0 0;color:#46524c;font-size:1.125rem}
nav{display:flex;flex-wrap:wrap;justify-content:center;align-items:center;gap:.75rem 1.5rem;margin-top:2rem;font-weight:500}
nav a{color:#15803d}
nav a.button{padding:.7rem 1.1rem;border-radius:8px;background:#15803d;color:#fff;text-decoration:none}
nav a.button:hover{background:#166534}
a:focus-visible{outline:2px solid #15803d;outline-offset:3px}
</style>
</head>
<body>
<header><a href="/"><svg width="24" height="24" viewBox="0 0 100 100" aria-hidden="true"><path d="M50 10 75 20v25q0 20-25 40Q25 65 25 45V20Z" fill="#16a34a"/><path d="m40 45 7 7 13-14" stroke="#fff" stroke-width="6" stroke-linecap="round" stroke-linejoin="round" fill="none"/></svg>ExtensionShield</a></header>
<main>
<p class="code">410</p>
<h1>This page has been removed</h1>
<p class="text">It is no longer part of ExtensionShield and will not come back.</p>
<nav aria-label="Where to go next"><a class="button" href="/scan">Scan an extension</a><a href="/guides">Guides</a><a href="/research">Research</a><a href="/">Homepage</a></nav>
</main>
</body>
</html>`;
