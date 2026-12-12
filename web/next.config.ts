import type { NextConfig } from "next";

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
];

const nextConfig: NextConfig = {
  // Current public URLs have no trailing slash (e.g. /guides/<slug>).
  trailingSlash: false,
  poweredByHeader: false,
  reactStrictMode: true,
  // Wait for guide metadata and visibility before sending the HTML status/head.
  htmlLimitedBots: /.*/,
  async headers() {
    return [{ source: "/:path*", headers: securityHeaders }];
  },
};

export default nextConfig;
