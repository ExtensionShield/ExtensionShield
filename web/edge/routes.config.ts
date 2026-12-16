/**
 * Which public paths the new Next.js site answers. Everything else goes to
 * the current site (FastAPI + Vite) unchanged.
 *
 * Cutover is one line per group: set `live: true`. Rolling back is setting it
 * to `false` again. When groups overlap, the most specific path decides, so
 * /research/methodology keeps its own switch inside /research. Nothing here changes redirects, 410s or noindex, which
 * come from routing-manifest.json for both sites.
 */
export type RouteGroup = {
  /** Short name used in logs and the report. */
  name: string;
  /** Exact paths and path prefixes (a prefix also matches everything below it). */
  paths: string[];
  /** Paths and prefixes inside `paths` that the group never answers. */
  except?: string[];
  /** true = served by Next.js. */
  live: boolean;
};

export const ROUTE_GROUPS: RouteGroup[] = [
  { name: "articles", paths: ["/guides", "/research"], live: true },
  { name: "methodology", paths: ["/research/methodology"], live: true },
  { name: "open-source", paths: ["/open-source", "/contribute", "/gsoc/ideas"], live: true },
  // /community: the leaderboard and the review queue. Its "Start reviewing" and
  // later queue pages need sign-in, so it goes live with "auth" or after it.
  { name: "community", paths: ["/community"], live: true },
  { name: "company", paths: ["/about", "/privacy-policy", "/careers"], except: ["/careers/apply"], live: true },
  // The application form, which posts to /api/careers/apply.
  { name: "careers-apply", paths: ["/careers/apply"], live: true },
  {
    name: "landing",
    paths: [
      "/free-extension-scanner",
      "/is-this-chrome-extension-safe",
      "/chrome-extension-permissions",
      "/extension-security",
      "/extension-governance",
      "/glossary",
    ],
    live: true,
  },
  // One challenge edition, and the hub that lists the editions.
  { name: "challenge-editions", paths: ["/challenge/nexus-spring-2026"], live: true },
  { name: "challenge", paths: ["/challenge"], live: true },
  { name: "sitemap", paths: ["/sitemap.xml", "/sitemaps", "/robots.txt"], live: true },
  { name: "homepage", paths: ["/"], live: true },
  // Sign-in (/auth/sign-in, /auth/callback, /auth/sign-out). Live together
  // with the signed-in pages, so nobody is signed out between two sites.
  { name: "auth", paths: ["/auth"], live: true },
  // The CRX/ZIP inspector: opening a build needs sign-in, so it goes live with "auth".
  { name: "upload", paths: ["/scan/upload"], live: true },
  // Signed-in pages and the old addresses that led to them. Live with "auth".
  { name: "account", paths: ["/scan/history", "/settings"], live: true },
  { name: "old-paths", paths: ["/history", "/scan-history", "/reports", "/extension", "/scanner"], live: true },
  // The scanner and extension reports. Upload and scan history need sign-in,
  // which stays on the current site.
  { name: "scan", paths: ["/scan"], except: ["/scan/upload", "/scan/history"], live: true },
];

/** Whether a group is switched to Next.js in production. */
export const isLive = (name: string): boolean => ROUTE_GROUPS.some((g) => g.name === name && g.live);

/** Next.js's assets and editorial endpoints, independent of public cutover. */
export const NEXT_ONLY_PREFIXES = ["/_next", "/_web", "/api/preview", "/api/drupal"];

/**
 * Always the LEGACY_ORIGIN: the scan API (FastAPI), and the former site's
 * script bundles, which its pages and any tab still open on them load.
 * Everything else no group claims goes to Next.js.
 */
export const LEGACY_PREFIXES = ["/api", "/health", "/assets"];
