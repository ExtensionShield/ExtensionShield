import { beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("server-only", () => ({}));
// Stands in for the Next.js cache: one kept result per set of arguments, and a failed read is not kept.
vi.mock("next/cache", () => ({
  unstable_cache: (read: (...args: unknown[]) => Promise<unknown>) => {
    const kept = new Map<string, unknown>();
    return async (...args: unknown[]) => {
      const key = JSON.stringify(args);
      if (!kept.has(key)) kept.set(key, await read(...args));
      return kept.get(key);
    };
  },
}));

const OLD = "a".repeat(32);
const NEW = "b".repeat(32);
const ago = (minutes: number) => new Date(Date.now() - minutes * 60_000).toISOString();
const scan = (id: string, timestamp: string) => ({
  extension_id: id,
  extension_name: `Example ${id[0]}`,
  timestamp,
  status: "completed",
  final_verdict: "NEEDS_REVIEW",
});

let saved: ReturnType<typeof scan>[];
let listReads: number;
let listFails: boolean;

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

beforeEach(() => {
  vi.resetModules();
  vi.spyOn(console, "error").mockImplementation(() => {});
  delete (globalThis as { __esNewestScan?: number }).__esNewestScan;
  process.env.SCAN_API_ORIGIN = "http://127.0.0.1:8007";
  saved = [scan(OLD, ago(60))];
  listReads = 0;
  listFails = false;
  vi.stubGlobal("fetch", async (url: string) => {
    const { pathname } = new URL(url);
    if (pathname === "/api/recent") {
      listReads += 1;
      return listFails ? json({}, 503) : json({ recent: saved });
    }
    const found = saved.find((s) => pathname.endsWith(s.extension_id));
    return found ? json(found) : json({ _st: "not_found" });
  });
});

const names = (rows: { id: string }[]) => rows.map((r) => r.id);

describe("the recent scans list", () => {
  it("shows a new scan as soon as its report has been opened", async () => {
    const { getRecentScans, getReport } = await import("@/scan/server");
    expect(names(await getRecentScans(10))).toEqual([OLD]);
    saved = [scan(NEW, ago(0)), ...saved];
    expect((await getReport(NEW)).kind).toBe("report");
    expect(names(await getRecentScans(10))).toEqual([NEW, OLD]);
  });

  it("is read once per new scan, however often the report is opened", async () => {
    const { getRecentScans, getReport } = await import("@/scan/server");
    await getRecentScans(10);
    saved = [scan(NEW, ago(0)), ...saved];
    for (let i = 0; i < 5; i += 1) {
      await getReport(NEW);
      await getRecentScans(10);
    }
    expect(listReads).toBe(2);
  });

  it("reads the long list, a heavy read for the API, on its timer only", async () => {
    const { getRecentScans, getReport, recentCount } = await import("@/scan/server");
    expect(recentCount(60)).toBeUndefined();
    await getRecentScans(60);
    expect(recentCount(60)).toBe(1);
    saved = [scan(NEW, ago(0)), ...saved];
    await getReport(NEW);
    await getRecentScans(60);
    expect(listReads).toBe(1);
  });

  it("is not read again when an old report is opened", async () => {
    const { getRecentScans, getReport } = await import("@/scan/server");
    await getRecentScans(10);
    await getReport(OLD);
    await getRecentScans(10);
    expect(listReads).toBe(1);
  });

  it("keeps showing the last list when the new read fails", async () => {
    const { getRecentScans, getReport } = await import("@/scan/server");
    await getRecentScans(10);
    saved = [scan(NEW, ago(0)), ...saved];
    await getReport(NEW);
    listFails = true;
    expect(names(await getRecentScans(10))).toEqual([OLD]);
    listFails = false;
    expect(names(await getRecentScans(10))).toEqual([NEW, OLD]);
  });
});

describe("the list's version", () => {
  it.each([
    ["no time", null],
    ["a time that is not a date", "soon"],
    ["an old scan", ago(30)],
    ["a time in the future", ago(-30)],
  ])("does not move for %s", async (_, at) => {
    const { listVersion, noteReport } = await import("@/scan/recent-version");
    noteReport(at);
    expect(listVersion()).toBe("0");
  });

  it("never goes back", async () => {
    const { listVersion, noteReport } = await import("@/scan/recent-version");
    noteReport(ago(1));
    const newest = listVersion();
    noteReport(ago(5));
    expect(listVersion()).toBe(newest);
  });
});

describe("the homepage's real example", () => {
  it("is an extension whose saved verdict is Allowed", async () => {
    saved = [{ ...scan(OLD, ago(5)), final_verdict: "ALLOW" }];
    const { getShowcase } = await import("@/scan/server");
    expect(await getShowcase(OLD)).toMatchObject({ id: OLD, name: "Example a", verdictLabel: "Allowed", icon: null });
  });

  it("is read once for visits that arrive together", async () => {
    let reads = 0;
    const good = { ...scan(OLD, ago(5)), final_verdict: "ALLOW" };
    vi.stubGlobal("fetch", async (url: string) => { if (!url.includes("/icon/")) reads += 1; return json(good); });
    const { getShowcase } = await import("@/scan/server");
    const all = await Promise.all([getShowcase(OLD), getShowcase(OLD), getShowcase(OLD)]);
    expect(all.map((s) => s?.id)).toEqual([OLD, OLD, OLD]);
    expect(reads).toBe(1);
  });

  it("carries a small store icon with it", async () => {
    saved = [{ ...scan(OLD, ago(5)), final_verdict: "ALLOW" }];
    vi.stubGlobal("fetch", async (url: string) =>
      url.includes("/icon/") ? new Response(new Uint8Array([1, 2, 3]), { headers: { "content-type": "image/png" } }) : json(saved[0]));
    const { getShowcase } = await import("@/scan/server");
    expect((await getShowcase(OLD))?.icon).toBe("data:image/png;base64,AQID");
  });

  it("is never one with another verdict, or with no report", async () => {
    const { getShowcase } = await import("@/scan/server");
    expect(await getShowcase(OLD)).toBeNull();
    expect(await getShowcase(NEW)).toBeNull();
  });

  it("is left out while the API can't be read, asks once a minute, and then comes back", async () => {
    vi.useFakeTimers();
    try {
      let reads = 0;
      const good = { ...scan(OLD, ago(5)), final_verdict: "ALLOW" };
      vi.stubGlobal("fetch", async (url: string) => { if (url.includes("/icon/")) return json({}, 404); reads += 1; if (reads === 1) throw new Error("down"); return json(good); });
      const { getShowcase } = await import("@/scan/server");
      expect(await getShowcase(OLD)).toBeNull();
      expect(await getShowcase(OLD)).toBeNull();
      expect(reads).toBe(1);
      vi.advanceTimersByTime(61_000);
      expect(await getShowcase(OLD)).toMatchObject({ id: OLD });
    } finally {
      vi.useRealTimers();
    }
  });
});
