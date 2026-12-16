/**
 * Cloudflare Worker in front of extensionshield.com. Not deployed: see
 * README.md ("Edge router") for the rollout steps, which need approval.
 *
 * It answers 301s and 410s itself and forwards everything else, unchanged:
 * /api to the scan API (FastAPI), every other address to the Next.js site.
 */
import manifest from "./routing-manifest.json";
import { decide, GONE_HTML, type RoutingManifest } from "./router";

export interface Env {
  /** The scan API (FastAPI), e.g. https://legacy-origin.example */
  LEGACY_ORIGIN: string;
  /** New Next.js site, e.g. https://web-origin.example */
  NEXT_ORIGIN: string;
  /** Hostname covered by the editor-only Cloudflare Access application. */
  PREVIEW_HOST?: string;
  /**
   * Hostname of the Access-protected staging site. Every response there,
   * from either site and including 301s and 410s, is noindex and never stored.
   * Never set in production.
   */
  STAGING_HOST?: string;
  /**
   * Shared with the scan API (its ES_EDGE_SECRET). With it set, the API counts
   * its per-address limits by the visitor's address this Worker passes on.
   * A secret, never a var: `npx wrangler secret put ES_EDGE_SECRET`.
   */
  ES_EDGE_SECRET?: string;
}

/**
 * Written only here, for the scan API (src/extension_shield/api/visitor_address.py
 * reads the same names). A copy sent by a visitor is always dropped.
 */
const EDGE_AUTH_HEADER = "X-ES-Edge-Auth";
const VISITOR_ADDRESS_HEADER = "X-ES-Visitor-IP";

const worker = {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const decision = decide(url.pathname, url.search, manifest as RoutingManifest);
    const preview = url.hostname === env.PREVIEW_HOST;
    const staging = Boolean(env.STAGING_HOST) && url.hostname === env.STAGING_HOST;
    const hidden = preview || staging;

    if (decision.kind === "redirect") {
      return new Response(null, {
        status: 301,
        headers: {
          Location: decision.location,
          "Cache-Control": hidden ? "private, no-store" : "public, max-age=3600",
          ...(hidden ? { "X-Robots-Tag": "noindex" } : {}),
        },
      });
    }
    if (decision.kind === "gone") {
      return new Response(GONE_HTML, {
        status: 410,
        headers: {
          "Content-Type": "text/html; charset=utf-8",
          "X-Robots-Tag": "noindex",
          ...(hidden ? { "Cache-Control": "private, no-store" } : {}),
        },
      });
    }

    const site = preview ? "next" : decision.site;
    const origin = new URL(site === "next" ? env.NEXT_ORIGIN : env.LEGACY_ORIGIN);
    const upstream = new URL(url.pathname + url.search, origin);
    const forwarded = new Request(upstream, request);
    forwarded.headers.delete("X-ES-Preview-Host");
    if (preview) forwarded.headers.set("X-ES-Preview-Host", url.hostname);
    forwarded.headers.delete(EDGE_AUTH_HEADER);
    forwarded.headers.delete(VISITOR_ADDRESS_HEADER);
    // The address Cloudflare reports for this visitor, vouched for with the shared secret.
    const visitor = request.headers.get("CF-Connecting-IP");
    if (site === "legacy" && env.ES_EDGE_SECRET && visitor) {
      forwarded.headers.set(EDGE_AUTH_HEADER, env.ES_EDGE_SECRET);
      forwarded.headers.set(VISITOR_ADDRESS_HEADER, visitor);
    }
    const response = await fetch(forwarded, { redirect: "manual" });

    const headers = new Headers(response.headers);
    headers.set("X-ES-Origin", site);
    if (hidden || decision.noindex) headers.set("X-Robots-Tag", "noindex");
    if (hidden) headers.set("Cache-Control", "private, no-store");
    return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
  },
};

export default worker;
