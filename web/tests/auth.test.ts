import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest, NextResponse } from "next/server";
import { AUTH_ERRORS, authErrorMessage, safeReturnPath } from "@/auth/config";
import { hasSessionCookie, refreshSession } from "@/auth/proxy-session";
import { isLive, ROUTE_GROUPS } from "../edge/routes.config";
import { decide, type RoutingManifest } from "../edge/router";
import manifest from "../edge/routing-manifest.json";

const { client, store } = vi.hoisted(() => ({
  client: {
    auth: {
      exchangeCodeForSession: vi.fn(),
      verifyOtp: vi.fn(),
      signOut: vi.fn(),
    },
  },
  store: new Map<string, string>(),
}));
vi.mock("next/headers", () => ({
  cookies: async () => ({
    get: (name: string) => (store.has(name) ? { name, value: store.get(name)! } : undefined),
    getAll: () => [...store].map(([name, value]) => ({ name, value })),
    set: vi.fn(),
  }),
}));
vi.mock("@/auth/server", () => ({ serverClient: async () => client }));

const { GET: callback } = await import("../app/auth/callback/route");
const { POST: signOut } = await import("../app/auth/sign-out/route");
const { GET: diagnostics } = await import("../app/auth/diagnostics/route");

const origin = "https://preview.example.test";
const req = (path: string) => new NextRequest(new URL(path, origin));
const post = (headers: Record<string, string>) =>
  new NextRequest(new URL("/auth/sign-out", origin), { method: "POST", headers });

beforeEach(() => store.clear());
afterEach(() => vi.resetAllMocks());

describe("return paths", () => {
  it.each([
    [null, "/"],
    ["", "/"],
    ["/scan/history", "/scan/history"],
    ["/scan/results/abc?tab=files", "/scan/results/abc?tab=files"],
    ["https://evil.example/", "/"],
    ["//evil.example/", "/"],
    ["/\\evil.example", "/"],
    ["\\\\evil.example", "/"],
    ["/auth/callback", "/"],
    ["/auth/sign-in?next=/x", "/"],
    ["/scan\u0000", "/"],
    ["javascript:alert(1)", "/"],
    ["/.//evil.com", "/"],
    ["/a/..//evil.com", "/"],
    ["/%2e//evil.com", "/"],
    ["/scan/../guides", "/guides"],
    ["/auth/../auth/callback", "/"],
  ])("%j -> %s", (input, expected) => {
    expect(safeReturnPath(input)).toBe(expected);
  });
});

describe("/auth/callback", () => {
  it("returns to the remembered page after exchanging the code, and clears the reminder", async () => {
    store.set("es_auth_next", encodeURIComponent("/scan/history"));
    client.auth.exchangeCodeForSession.mockResolvedValue({ error: null });
    const res = await callback(req("/auth/callback?code=abc"));
    expect(client.auth.exchangeCodeForSession).toHaveBeenCalledWith("abc");
    expect(res.status).toBe(303);
    expect(res.headers.get("location")).toBe("/scan/history");
    expect(res.headers.get("cache-control")).toBe("private, no-store");
    expect(res.headers.get("set-cookie")).toMatch(/es_auth_next=;.*Max-Age=0/i);
  });

  it.each(["/.//evil.com", "/a/..//evil.com", "/%2e//evil.com"])("never redirects off-site for %s", async (value) => {
    store.set("es_auth_next", encodeURIComponent(value));
    client.auth.exchangeCodeForSession.mockResolvedValue({ error: new Error("x") });
    const location = (await callback(req("/auth/callback?code=abc"))).headers.get("location")!;
    expect(location.startsWith("/?authError=")).toBe(true);
  });

  it("refuses a remembered page on another site", async () => {
    store.set("es_auth_next", encodeURIComponent("//evil.example/"));
    client.auth.exchangeCodeForSession.mockResolvedValue({ error: null });
    const res = await callback(req("/auth/callback?code=abc"));
    expect(res.headers.get("location")).toBe("/");
  });

  it("goes back with authError when the exchange fails", async () => {
    client.auth.exchangeCodeForSession.mockResolvedValue({ error: new Error("bad verifier") });
    const res = await callback(req("/auth/callback?code=abc"));
    const location = new URL(res.headers.get("location")!, origin);
    expect(location.pathname).toBe("/");
    expect(location.searchParams.get("authError")).toBe("failed");
  });

  it("maps the provider's error to a fixed code without exchanging anything", async () => {
    const res = await callback(req("/auth/callback?error=access_denied&error_description=Visit%20evil.example"));
    expect(new URL(res.headers.get("location")!, origin).searchParams.get("authError")).toBe("cancelled");
    const other = await callback(req("/auth/callback?error=server_error&error_description=anything"));
    expect(new URL(other.headers.get("location")!, origin).searchParams.get("authError")).toBe("failed");
    expect(client.auth.exchangeCodeForSession).not.toHaveBeenCalled();
  });

  it("shows only fixed messages for an error code", () => {
    expect(authErrorMessage("cancelled")).toBe("Sign-in was cancelled.");
    expect(authErrorMessage("Call 555 to verify your account")).toBe(AUTH_ERRORS.failed);
    expect(authErrorMessage(undefined)).toBeUndefined();
    for (const name of ["__proto__", "constructor", "toString", "valueOf", "hasOwnProperty"]) {
      expect(authErrorMessage(name), name).toBe(AUTH_ERRORS.failed);
    }
  });

  it("ignores token-hash links, which would let another browser's link sign this one in", async () => {
    const res = await callback(req("/auth/callback?token_hash=t1&type=magiclink"));
    expect(client.auth.verifyOtp).not.toHaveBeenCalled();
    expect(client.auth.exchangeCodeForSession).not.toHaveBeenCalled();
    expect(res.headers.get("location")).toBe("/");
  });

  it("survives a malformed return-path cookie", async () => {
    store.set("es_auth_next", "%E0%A4%A");
    client.auth.exchangeCodeForSession.mockResolvedValue({ error: null });
    const res = await callback(req("/auth/callback?code=abc"));
    expect(res.status).toBe(303);
    expect(res.headers.get("location")).toBe("/");
  });

  it("just returns when opened by hand", async () => {
    const res = await callback(req("/auth/callback"));
    expect(res.headers.get("location")).toBe("/");
  });
});

describe("/auth/sign-out and /auth/diagnostics", () => {
  it("signs out this browser and goes home", async () => {
    client.auth.signOut.mockResolvedValue({ error: null });
    const res = await signOut(post({ "sec-fetch-site": "same-origin" }));
    expect(client.auth.signOut).toHaveBeenCalledWith({ scope: "local" });
    expect(res.status).toBe(303);
    expect(res.headers.get("location")).toBe("/");
  });

  it("refuses a sign-out posted from another site", async () => {
    const attempts: Record<string, string>[] = [{ "sec-fetch-site": "cross-site" }, { origin: "https://evil.example" }, {}];
    for (const headers of attempts) {
      const res = await signOut(post(headers));
      expect(res.status, JSON.stringify(headers)).toBe(403);
    }
    expect(await signOut(post({ origin: "https://extensionshield.com" }))).toHaveProperty("status", 303);
    vi.stubEnv("PREVIEW_HOST", "preview.example.test");
    expect(await signOut(post({ origin }))).toHaveProperty("status", 303);
    vi.unstubAllEnvs();
    expect(client.auth.signOut).toHaveBeenCalledTimes(2);
  });

  it("answers the old diagnostics page with 410", async () => {
    const res = diagnostics();
    expect(res.status).toBe(410);
    expect(res.headers.get("x-robots-tag")).toBe("noindex");
  });
});

describe("routing", () => {
  it("serves sign-in from Next.js", () => {
    expect(ROUTE_GROUPS.find((g) => g.name === "auth")?.live).toBe(true);
    expect(isLive("auth")).toBe(true);
    expect(isLive("homepage")).toBe(true);
    for (const path of ["/auth/callback", "/auth/sign-in", "/auth/diagnostics"]) {
      expect(decide(path, "", manifest as RoutingManifest)).toMatchObject({ kind: "origin", site: "next" });
    }
  });

  it("sends sign-in to Next.js once the group is live", () => {
    const live = ROUTE_GROUPS.map((g) => (g.name === "auth" ? { ...g, live: true } : g));
    expect(decide("/auth/callback", "?code=x", manifest as RoutingManifest, live)).toMatchObject({ kind: "origin", site: "next" });
  });
});

describe("session refresh in the proxy", () => {
  it("leaves visitors without a session cookie alone", async () => {
    const request = req("/guides");
    const response = NextResponse.next();
    expect(hasSessionCookie(request)).toBe(false);
    expect(await refreshSession(request, response)).toBe(response);
  });

  it("recognises Supabase session cookies, including split ones", () => {
    const request = req("/");
    request.cookies.set("sb-abcd-auth-token.0", "x");
    expect(hasSessionCookie(request)).toBe(true);
  });
});
