/**
 * Cloudflare Worker in front of extensionshield.com. Not deployed: see
 * README.md ("Edge router") for the rollout steps, which need approval.
 *
 * It answers 301s and 410s itself and forwards everything else, unchanged, to
 * either the Next.js site or the current FastAPI + Vite site.
 */
import manifest from "./routing-manifest.json";
import { decide, GONE_HTML, type RoutingManifest } from "./router";

export interface Env {
  /** Current site (FastAPI + Vite), e.g. https://legacy-origin.example */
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
}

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
    const response = await fetch(forwarded, { redirect: "manual" });

    const headers = new Headers(response.headers);
    headers.set("X-ES-Origin", site);
    if (hidden || decision.noindex) headers.set("X-Robots-Tag", "noindex");
    if (hidden) headers.set("Cache-Control", "private, no-store");
    return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
  },
};

export default worker;
