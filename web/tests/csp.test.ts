import { describe, expect, it } from "vitest";
import { HSTS, SITE_CSP, signInCsp } from "../src/lib/csp";

const directive = (csp: string, name: string) => csp.split("; ").find((d) => d.startsWith(`${name} `)) ?? "";

describe("content security policy", () => {
  it("keeps the site's baseline on every page", () => {
    for (const csp of [SITE_CSP, signInCsp("abc")]) {
      for (const d of ["default-src 'self'", "base-uri 'self'", "object-src 'none'", "frame-ancestors 'none'", "form-action 'self'"]) {
        expect(csp).toContain(d);
      }
    }
  });

  it("lets the sign-in page run only this site's scripts and the nonced ones, with no Google tags", () => {
    const script = directive(signInCsp("abc"), "script-src");
    expect(script).toBe("script-src 'self' 'nonce-abc' https://static.cloudflareinsights.com");
    expect(signInCsp("abc")).not.toContain("google");
    expect(signInCsp("abc")).not.toContain("unsafe-eval");
  });

  it("never allows eval or wildcard script sources", () => {
    expect(SITE_CSP).not.toContain("unsafe-eval");
    const sources = directive(SITE_CSP, "script-src").split(" ").slice(1);
    expect(sources.filter((s) => s.includes("*") || s === "https:" || s === "data:")).toEqual([]);
  });

  it("sends the same HSTS as the current site", () => {
    expect(HSTS).toBe("max-age=31536000; includeSubDomains");
  });
});
