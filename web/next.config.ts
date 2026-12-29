import type { NextConfig } from "next";
import { HSTS, SITE_CSP, SITE_CSP_SOURCE } from "./src/lib/csp";

/** The public website. How it works: docs/website.md. */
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
  // Local review only (LOCAL_API_PROXY=1 at build time): the browser's API
  // calls go to /api on this origin, and this forwards them to the scan API,
  // as the edge router does in production before Next.js sees them. This
  // app's own /api routes (preview, Drupal publishing) match first. Never set
  // in production.
  async rewrites() {
    const api = process.env.LOCAL_API_PROXY === "1" ? process.env.SCAN_API_ORIGIN?.trim() : undefined;
    // In local development the extensions' store icons come from the scan API too, so lists look as they do live.
    const icons = process.env.NODE_ENV === "development" && process.env.SCAN_API_ORIGIN
      ? [{ source: "/api/scan/icon/:id", destination: `${new URL(process.env.SCAN_API_ORIGIN.trim()).origin}/api/scan/icon/:id` }]
      : [];
    const fallback = api ? [{ source: "/api/:path*", destination: `${new URL(api).origin}/api/:path*` }] : [];
    return { beforeFiles: [], afterFiles: [], fallback: [...icons, ...fallback] };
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
