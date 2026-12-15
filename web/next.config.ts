import type { NextConfig } from "next";
import { HSTS, SITE_CSP, SITE_CSP_SOURCE } from "./src/lib/csp";

/**
 * Public editorial frontend. See README.md for the architecture and the
 * cutover rules. Production routing is NOT changed by this app: the existing
 * Vite site keeps serving every public path until a route group is approved.
 */
const securityHeaders = [
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=(), interest-cohort=()" },
  { key: "Strict-Transport-Security", value: HSTS },
];

const nextConfig: NextConfig = {
  // Current public URLs have no trailing slash (e.g. /guides/<slug>).
  trailingSlash: false,
  poweredByHeader: false,
  reactStrictMode: true,
  // Wait for guide metadata and visibility before sending the HTML status/head.
  htmlLimitedBots: /.*/,
  // Only static site images. Drupal checks the visibility of its own files.
  images: {
    localPatterns: [{ pathname: "/_web/img/**" }],
    formats: ["image/avif", "image/webp"],
  },
  // Local and staging only: the browser's scan calls go to /api on this
  // origin, and these forward them to the scan API. In production the edge
  // sends /api to FastAPI before Next.js sees it. Read at build time.
  //
  // Local review only: with LEGACY_ORIGIN set (the current site, e.g. the local
  // FastAPI on 8007), any path this app has no page or file for is answered by
  // the current site, so one port shows the whole site the way the edge router
  // will once every group is live: /challenge, /scan/upload, sign-in, the
  // current site's scripts and API. Never set in production, where the Worker
  // picks the site and adds noindex headers.
  async rewrites() {
    const api = process.env.SCAN_API_ORIGIN?.trim();
    const legacy = process.env.LEGACY_ORIGIN?.trim();
    const fallback = [
      ...(api ? ["/api/scan/:path*", "/api/recent", "/api/feedback", "/api/careers/apply"].map((source) => ({ source, destination: `${new URL(api).origin}${source}` })) : []),
      ...(legacy ? [{ source: "/:path*", destination: `${new URL(legacy).origin}/:path*` }] : []),
    ];
    return { beforeFiles: [], afterFiles: [], fallback };
  },
  async headers() {
    return [
      { source: "/:path*", headers: securityHeaders },
      // The private pages get a stricter policy with a nonce, from proxy.ts.
      { source: SITE_CSP_SOURCE, headers: [{ key: "Content-Security-Policy", value: SITE_CSP }] },
    ];
  },
};

export default nextConfig;
