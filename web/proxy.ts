import { NextResponse, type NextRequest } from "next/server";
import manifest from "./edge/routing-manifest.json";
import { decide, GONE_HTML, type RoutingManifest } from "./edge/router";
import { refreshSession } from "./src/auth/proxy-session";
import { SIGN_IN_PATH, signInCsp } from "./src/lib/csp";

/**
 * Same 301s and 410s as the edge router and FastAPI, from the same manifest,
 * so the Next.js site behaves correctly when reached directly (local testing,
 * staging) and not only through the Worker. Choosing a site is the Worker's
 * job; here every other request continues, with a signed-in visitor's
 * session refreshed first.
 */
export async function proxy(request: NextRequest) {
  const { pathname, search } = request.nextUrl;
  const decision = decide(pathname, search, manifest as RoutingManifest);
  if (decision.kind === "redirect") {
    return NextResponse.redirect(new URL(decision.location, request.url), 301);
  }
  if (decision.kind === "gone") {
    return new NextResponse(GONE_HTML, {
      status: 410,
      headers: { "Content-Type": "text/html; charset=utf-8", "X-Robots-Tag": "noindex" },
    });
  }
  // An editor's draft preview: never indexed, never stored by a cache.
  if (request.cookies.has("__prerender_bypass") || request.cookies.has("es_preview")) {
    const response = NextResponse.next();
    response.headers.set("X-Robots-Tag", "noindex");
    response.headers.set("Cache-Control", "private, no-store");
    response.headers.set("Referrer-Policy", "no-referrer");
    return refreshSession(request, response);
  }
  if (pathname === SIGN_IN_PATH || pathname.startsWith(`${SIGN_IN_PATH}/`)) {
    // A fresh nonce per request. Next.js reads the policy from the request and
    // puts the nonce on its own scripts; the browser gets the same policy.
    const nonce = btoa(crypto.randomUUID());
    const csp = signInCsp(nonce);
    const extra = { "Content-Security-Policy": csp };
    const headers = new Headers(request.headers);
    headers.set("Content-Security-Policy", csp);
    const response = await refreshSession(request, NextResponse.next({ request: { headers } }), extra);
    response.headers.set("Content-Security-Policy", csp);
    return response;
  }
  return refreshSession(request, NextResponse.next());
}

export const config = {
  // Pages only: not Next.js assets, the API, or files with an extension.
  matcher: ["/((?!_next/|_web/|api/|.*\\.[a-z0-9]+$).*)"],
};
