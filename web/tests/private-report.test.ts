import { describe, expect, it, vi } from "vitest";
import { fetchPrivateReport, reportIdFromPath, storedAccessToken } from "@/report/privateReport";

function storage(entries: Record<string, string>) {
  const keys = Object.keys(entries);
  return { length: keys.length, key: (i: number) => keys[i] ?? null, getItem: (k: string) => entries[k] ?? null };
}

const NOW = 1_800_000_000_000;
const session = (token: string, expiresAt = NOW / 1000 + 3600) => JSON.stringify({ access_token: token, expires_at: expiresAt, refresh_token: "r" });

describe("private reports: reading the report address", () => {
  it("accepts upload IDs, extension IDs and slugs", () => {
    expect(reportIdFromPath("/scan/results/3f2a9c1e-5b7d-4e8a-9c0f-1a2b3c4d5e6f")).toBe("3f2a9c1e-5b7d-4e8a-9c0f-1a2b3c4d5e6f");
    expect(reportIdFromPath("/scan/results/abcdefghijklmnopabcdefghijklmnop/")).toBe("abcdefghijklmnopabcdefghijklmnop");
    expect(reportIdFromPath("/scan/results/my-extension")).toBe("my-extension");
  });

  it("refuses anything else", () => {
    for (const path of ["/scan/results/", "/scan/results/a/b", "/scan/results/..%2Fapi", "/scan/results/%E0%A4%A", "/guides/x", "/scan/results/UPPER"]) {
      expect(reportIdFromPath(path), path).toBeNull();
    }
  });
});

describe("private reports: the stored sign-in", () => {
  it("reads the session the current site keeps", () => {
    expect(storedAccessToken(storage({ "sb-abcref-auth-token": session("tok") }), NOW)).toBe("tok");
  });

  it("reads the older currentSession shape", () => {
    const value = JSON.stringify({ currentSession: { access_token: "old", expires_at: NOW / 1000 + 3600 } });
    expect(storedAccessToken(storage({ "sb-abcref-auth-token": value }), NOW)).toBe("old");
  });

  it("skips expired or nearly expired sessions, other keys and junk", () => {
    expect(storedAccessToken(storage({ "sb-abcref-auth-token": session("tok", NOW / 1000 + 10) }), NOW)).toBeNull();
    expect(storedAccessToken(storage({ "sb-abcref-auth-token": session("tok", NOW / 1000 - 60) }), NOW)).toBeNull();
    expect(storedAccessToken(storage({ "other-auth-token": session("tok"), "sb-abcref-code-verifier": "x" }), NOW)).toBeNull();
    expect(storedAccessToken(storage({ "sb-abcref-auth-token": "{not json" }), NOW)).toBeNull();
    expect(storedAccessToken(storage({ "sb-abcref-auth-token": JSON.stringify({ access_token: "tok" }) }), NOW)).toBeNull();
    expect(storedAccessToken(storage({}), NOW)).toBeNull();
  });
});

describe("private reports: asking the scan API as the owner", () => {
  const reply = (status: number, body: unknown) =>
    new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

  it("sends the token only to the same-origin results endpoint", async () => {
    const fetchImpl = vi.fn(async () => reply(200, { extension_id: "x" }));
    await fetchPrivateReport("3f2a9c1e-5b7d", "tok", fetchImpl as unknown as typeof fetch);
    const [url, init] = fetchImpl.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/api/scan/results/3f2a9c1e-5b7d");
    expect((init.headers as Record<string, string>).authorization).toBe("Bearer tok");
    expect(init.credentials).toBe("same-origin");
  });

  it("returns the report, an older report, or nothing", async () => {
    const call = (status: number, body: unknown) => fetchPrivateReport("id", "tok", (async () => reply(status, body)) as unknown as typeof fetch);
    expect(await call(200, { extension_id: "x" })).toEqual({ kind: "report", body: { extension_id: "x" } });
    expect(await call(200, { _st: "not_found", rescan_needed: true })).toEqual({ kind: "older" });
    expect(await call(200, { _st: "not_found" })).toEqual({ kind: "none" });
    expect(await call(404, { detail: "Scan results not found" })).toEqual({ kind: "none" });
    expect(await call(401, { detail: "expired" })).toEqual({ kind: "none" });
  });
});
