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
