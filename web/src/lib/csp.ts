/**
 * Content-Security-Policy for the Next.js site.
 *
 * Every page gets SITE_CSP. Next.js writes its page data into inline scripts,
 * so a static page needs 'unsafe-inline' for scripts; the policy still limits
 * where scripts, connections, frames and forms can come from or go to, and who
 * may frame the site. The hosts are the ones the pages load today: the Google
 * tags (src/components/Analytics.tsx), Cloudflare's analytics beacon, Supabase
 * for sign-in, and GitHub for the star count.
 *
 * The sign-in page, where passwords are typed, gets signInCsp(nonce) instead:
 * only scripts from this site and scripts carrying the request's nonce run, and
 * no Google tags load. proxy.ts sets it; Next.js adds the nonce to its own
 * scripts when the request carries the policy.
 */
const common = [
  "default-src 'self'",
  "base-uri 'self'",
  "object-src 'none'",
  "frame-ancestors 'none'",
  "form-action 'self'",
  "upgrade-insecure-requests",
  "style-src 'self' 'unsafe-inline'",
  "font-src 'self' data:",
  "img-src 'self' data: https:",
  "worker-src 'self'",
  "manifest-src 'self'",
];

const GOOGLE_TAGS = [
  "https://www.googletagmanager.com",
  "https://googleads.g.doubleclick.net",
  "https://www.googleadservices.com",
];
const CLOUDFLARE_BEACON = "https://static.cloudflareinsights.com";
const SUPABASE = "https://*.supabase.co";

export const SITE_CSP = [
  ...common,
  `script-src 'self' 'unsafe-inline' ${GOOGLE_TAGS.join(" ")} ${CLOUDFLARE_BEACON}`,
  `connect-src 'self' ${SUPABASE} https://api.github.com https://www.google.com https://ad.doubleclick.net https://www.google-analytics.com https://*.google-analytics.com ${GOOGLE_TAGS.join(" ")} https://cloudflareinsights.com`,
  "frame-src 'self' https://www.googletagmanager.com https://td.doubleclick.net",
].join("; ");

export const signInCsp = (nonce: string) =>
  [
    ...common,
    `script-src 'self' 'nonce-${nonce}' ${CLOUDFLARE_BEACON}`,
    `connect-src 'self' ${SUPABASE} https://cloudflareinsights.com`,
    "frame-src 'none'",
  ].join("; ");

/** Pages that get signInCsp instead of SITE_CSP. */
export const SIGN_IN_PATH = "/auth/sign-in";

/** Same value the current site sends. */
export const HSTS = "max-age=31536000; includeSubDomains";
