import { afterEach, describe, expect, it, vi } from "vitest";
import { DOWN, scanState, startScan } from "@/scan/client";

vi.mock("@/auth/token", () => ({ authHeader: async () => ({}) }));
afterEach(() => vi.unstubAllGlobals());

const ID = "a".repeat(32);
const answer = (status: number, body: unknown = {}) =>
  vi.stubGlobal("fetch", async () => new Response(typeof body === "string" ? body : JSON.stringify(body), { status }));
const fails = (name: string) =>
  vi.stubGlobal("fetch", async () => { throw Object.assign(new Error(name), { name }); });

describe("a scan when the API has a problem", () => {
  it.each([500, 502, 503, 522])("says that we are down on %i", async (status) => {
    answer(status, "<html>Error</html>");
    expect(await startScan(ID)).toEqual({ kind: "failed", message: DOWN });
    expect(await scanState(ID, new AbortController().signal)).toEqual({ kind: "down" });
  });

  it("says that we are down when nothing answers", async () => {
    fails("TimeoutError");
    expect(await startScan(ID)).toEqual({ kind: "failed", message: DOWN });
  });

  it("asks to check the internet when there is no connection", async () => {
    fails("TypeError");
    expect(await startScan(ID)).toMatchObject({ kind: "failed", message: expect.stringMatching(/^Can’t connect/) });
  });

  it("keeps the server's own words at the daily limit", async () => {
    answer(429, { detail: { message: "You've reached your daily scan limit (1 scan)." } });
    expect(await startScan(ID)).toMatchObject({ kind: "limited", message: "You've reached your daily scan limit (1 scan)." });
  });

  it("does not take a scan it cannot find for a server that is down", async () => {
    answer(404);
    expect(await scanState(ID, new AbortController().signal)).toEqual({ kind: "unknown" });
  });
});

describe("a rescan that somebody asks for", () => {
  const sent = (status: number, body: unknown) => {
    let asked = "";
    vi.stubGlobal("fetch", async (_: string, init: RequestInit) => {
      asked = String(init.body);
      return new Response(JSON.stringify(body), { status });
    });
    return () => JSON.parse(asked) as unknown;
  };

  it("asks for a new scan, and follows that one", async () => {
    const body = sent(200, { status: "running", attempt_id: "a1" });
    expect(await startScan(ID, { again: true })).toEqual({ kind: "running", attemptId: "a1" });
    expect(body()).toMatchObject({ refresh_coverage: true });
  });

  it("is ready at once when the store has nothing newer", async () => {
    sent(200, { status: "completed", already_scanned: true });
    expect(await startScan(ID, { again: true })).toEqual({ kind: "ready" });
  });

  it("gives the server's reason for not scanning again", async () => {
    sent(409, { detail: "The previous rescan failed. Try again after the refresh cooldown." });
    expect(await startScan(ID, { again: true })).toMatchObject({ kind: "failed", message: expect.stringContaining("cooldown") });
  });

  it("is not asked for by an ordinary scan", async () => {
    const body = sent(200, { status: "completed" });
    await startScan(ID);
    expect(body()).not.toHaveProperty("refresh_coverage");
  });
});
