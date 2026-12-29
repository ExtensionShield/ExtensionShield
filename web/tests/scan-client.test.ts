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
