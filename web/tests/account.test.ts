import { afterEach, describe, expect, it, vi } from "vitest";
import manifest from "../edge/routing-manifest.json";
import { decide, type RoutingManifest } from "../edge/router";
import { ROUTE_GROUPS } from "../edge/routes.config";

vi.mock("server-only", () => ({}));

const M = manifest as RoutingManifest;
const params = (id: string) => ({ params: Promise.resolve({ id }) });

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
  vi.resetModules();
});

describe("old addresses", () => {
  it("send scan-history aliases to /scan/history, temporarily", async () => {
    for (const route of ["../app/history/route", "../app/scan-history/route", "../app/reports/route"]) {
      const { GET } = await import(route);
      const res: Response = GET();
      expect(res.status, route).toBe(307);
      expect(res.headers.get("location")).toBe("/scan/history");
      expect(res.headers.get("cache-control")).toBe("private, no-store");
    }
  });

  it("send old report addresses to the report, permanently", async () => {
    const id = "abcdefghijklmnopabcdefghijklmnop";
    const cases: [string, string][] = [
      ["../app/reports/[id]/route", `/scan/results/${id}`],
      ["../app/extension/[id]/route", `/scan/results/${id}`],
      ["../app/extension/[id]/version/[hash]/route", `/scan/results/${id}`],
      ["../app/scanner/results/[id]/route", `/scan/results/${id}`],
      ["../app/scanner/progress/[id]/route", `/scan/progress/${id}`],
    ];
    for (const [route, location] of cases) {
      const { GET } = await import(route);
      const res: Response = await GET(new Request("https://x.test/"), params(id));
      expect(res.status, route).toBe(301);
      expect(res.headers.get("location"), route).toBe(location);
    }
  });

  it("never carry an unsafe identifier across", async () => {
    const { GET } = await import("../app/reports/[id]/route");
    for (const id of ["%2F%2Fevil.com", "..%2F..%2Fsettings", "%E0%A4%A", "UPPER"]) {
      const res: Response = await GET(new Request("https://x.test/"), params(id));
      expect(res.headers.get("location"), id).toBe("/scan");
    }
  });

  it("go to Next.js while history and settings wait for the account cutover", () => {
    for (const path of ["/history", "/scan-history", "/reports", "/reports/x", "/extension/x", "/scanner/results/x"]) {
      expect(decide(path, "", M), path).toMatchObject({ kind: "origin", site: "next" });
    }
    for (const path of ["/scan/history", "/settings"]) {
      expect(decide(path, "", M), path).toMatchObject({ kind: "origin", site: "legacy" });
    }
    const live = ROUTE_GROUPS.map((g) => (["account", "old-paths"].includes(g.name) ? { ...g, live: true } : g));
    for (const path of ["/history", "/reports/x", "/extension/x", "/scanner/results/x", "/scan/history", "/settings"]) {
      expect(decide(path, "", M, live), path).toMatchObject({ site: "next" });
    }
    // Pages that only share a prefix keep their own group.
    expect(decide("/extension-security", "", M, live)).toMatchObject({ site: "next", group: "landing" });
    // /scanner itself is a manifest redirect, before any group.
    expect(decide("/scanner", "", M, live)).toMatchObject({ kind: "redirect", location: "/scan" });
  });
});

describe("scan history read", () => {
  const reply = (status: number, body: unknown) =>
    new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

  it("sends the user's token and maps reports, rescans and unavailable rows", async () => {
    vi.stubEnv("SCAN_API_ORIGIN", "http://api.test");
    const fetchMock = vi.fn(async () =>
      reply(200, {
        history: [
          { extension_id: "abcdefghijklmnopabcdefghijklmnop", extension_name: "Pending", needs_rescan: true, created_at: "2026-12-01T00:00:00Z" },
          { extension_id: "upload-1a2b", extension_name: "My build", unavailable: true },
          { extension_id: "not valid!", needs_rescan: true },
          null,
        ],
      }),
    );
    vi.stubGlobal("fetch", fetchMock);
    const { getScanHistory } = await import("@/scan/server");
    const result = await getScanHistory("tok");
    const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("http://api.test/api/history?limit=100");
    expect((init.headers as Record<string, string>).authorization).toBe("Bearer tok");
    expect(init.cache).toBe("no-store");
    expect(result).toEqual({
      kind: "ok",
      rows: [
        { status: "rescan", id: "abcdefghijklmnopabcdefghijklmnop", name: "Pending", scannedAt: "2026-12-01T00:00:00Z" },
        { status: "unavailable", id: "upload-1a2b", name: "My build", scannedAt: null },
      ],
    });
  });

  it("keeps a private upload's report, whatever its id looks like, but only store extensions in public lists", async () => {
    vi.doMock("@/report/model/reportLead", () => ({ buildReportLead: () => ({ verdict: "ALLOW", verdictLabel: "Allow" }) }));
    vi.stubEnv("SCAN_API_ORIGIN", "http://api.test");
    const upload = { extension_id: "3f2a9c1e-5b7d-4e1f-9a2b-0c1d2e3f4a5b", extension_name: "My build", timestamp: "2026-12-02T00:00:00Z" };
    vi.stubGlobal("fetch", async (url: string) => reply(200, url.includes("/api/history") ? { history: [upload] } : { recent: [upload] }));
    const { getScanHistory, getRecentScans } = await import("@/scan/server");
    expect(await getScanHistory("tok")).toMatchObject({
      kind: "ok",
      rows: [{ status: "report", id: upload.extension_id, name: "My build", verdict: "ALLOW" }],
    });
    expect(await getRecentScans(10)).toEqual([]);
    vi.doUnmock("@/report/model/reportLead");
  });

  it("tells signed-out, turned-off and failing APIs apart", async () => {
    vi.stubEnv("SCAN_API_ORIGIN", "http://api.test");
    const { getScanHistory } = await import("@/scan/server");
    for (const [status, kind] of [[401, "signed-out"], [501, "off"], [500, "error"]] as const) {
      vi.stubGlobal("fetch", async () => reply(status, { detail: "x" }));
      expect((await getScanHistory("tok")).kind, String(status)).toBe(kind);
    }
  });
});
