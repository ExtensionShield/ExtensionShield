import { createHmac } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { revalidatePath, revalidateTag } from "next/cache";
import { POST } from "../app/api/drupal/publish/route";
import guide from "@/content/fixtures/articles/audit-crx-zip-before-release.json";
import research from "@/content/fixtures/articles/chrome-extension-risk-patterns-2026.json";
import homepage from "@/content/fixtures/homepage.json";
import openSource from "@/content/fixtures/pages/open-source--programs.json";
import honey from "@/content/fixtures/articles/honey.json";

vi.mock("server-only", () => ({}));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn(), revalidateTag: vi.fn() }));

const secret = "local-integration-test-secret-0123456789";
const event = JSON.stringify({ action: "publish", collection: "guide", slug: guide.slug });

function signedRequest(body = event, offset = 0, key = secret) {
  const timestamp = (Math.floor(Date.now() / 1000) + offset).toString();
  const signature = createHmac("sha256", key).update(timestamp + "." + body).digest("hex");
  return new Request("http://localhost/api/drupal/publish", {
    method: "POST",
    headers: { "x-pilot-timestamp": timestamp, "x-pilot-signature": signature },
    body,
  });
}

beforeEach(() => {
  vi.stubEnv("CONTENT_SOURCE", "drupal");
  vi.stubEnv("DRUPAL_ORIGIN", "http://127.0.0.1:18445");
  vi.stubEnv("DRUPAL_READER_USER", "pilot_reader");
  vi.stubEnv("DRUPAL_READER_PASSWORD", "test-password");
  vi.stubEnv("DRUPAL_PUBLISH_SECRET", secret);
});

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  vi.mocked(revalidatePath).mockClear();
  vi.mocked(revalidateTag).mockClear();
});

describe("Drupal publish hook", () => {
  it("rejects unsigned, tampered and expired events without contacting Drupal", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch");
    const unsigned = new Request("http://localhost/api/drupal/publish", { method: "POST", body: event });
    const tampered = new Request(unsigned.url, {
      method: "POST",
      body: JSON.stringify({ action: "withdraw", collection: "guide", slug: guide.slug }),
      headers: signedRequest().headers,
    });
    for (const request of [unsigned, tampered, signedRequest(event, -301), signedRequest(event, 301)]) {
      expect((await POST(request)).status).toBe(401);
    }
    expect(fetchMock).not.toHaveBeenCalled();
    expect(revalidatePath).not.toHaveBeenCalled();
  });

  it("rejects malformed, oversized or extra event data, even when signed", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch");
    for (const body of [
      "broken json", " ".repeat(1025), '{"action":"publish","collection":"guide","slug":"../admin"}', '{"action":"publish","slug":"test"}',
      '{"action":"publish","slug":"test","origin":"http://elsewhere.invalid"}',
    ]) {
      expect((await POST(signedRequest(body))).status).toBe(400);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("refetches the same slug for publish, withdrawal and a duplicate older event", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(Response.json(guide))
      .mockImplementation(async () => new Response(null, { status: 404 }));
    expect((await POST(signedRequest())).status).toBe(204);
    expect((await POST(signedRequest(JSON.stringify({ action: "withdraw", collection: "guide", slug: guide.slug })))).status).toBe(204);
    expect((await POST(signedRequest(event, -10))).status).toBe(204);
    expect(fetchMock).toHaveBeenCalledTimes(3);
    for (const [url] of fetchMock.mock.calls) {
      expect(String(url)).toBe(`http://127.0.0.1:18445/extension-shield-pilot/guides/${guide.slug}`);
    }
    expect(vi.mocked(revalidatePath).mock.calls).toEqual([
      [guide.path], ["/guides"], [guide.path], ["/guides"], [guide.path], ["/guides"],
    ]);
  });

  it("refreshes a research article and its index from an event that names the collection", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(Response.json(research));
    const body = JSON.stringify({ action: "publish", collection: "research", slug: research.slug });
    expect((await POST(signedRequest(body))).status).toBe(204);
    expect(String(fetchMock.mock.calls[0]?.[0])).toBe(
      `http://127.0.0.1:18445/extension-shield-pilot/research/${research.slug}`);
    expect(vi.mocked(revalidatePath).mock.calls).toEqual([[research.path], ["/research"]]);
  });

  it("rejects an event for an unknown collection or with extra keys", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch");
    for (const body of [
      JSON.stringify({ action: "publish", collection: "blog", slug: research.slug }),
      JSON.stringify({ action: "publish", collection: "homepage", slug: research.slug }),
      JSON.stringify({ action: "publish", collection: "research", slug: research.slug, path: "/x" }),
    ]) {
      expect((await POST(signedRequest(body))).status).toBe(400);
    }
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("reports a retryable response when the current revision cannot be read", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(null, { status: 503 }));
    expect((await POST(signedRequest())).status).toBe(502);
    expect(revalidatePath).not.toHaveBeenCalled();
  });

  it("refreshes the homepage on publish and withdrawal using the same signed endpoint", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(Response.json(homepage))
      .mockResolvedValueOnce(new Response(null, { status: 404 }));
    for (const action of ["publish", "withdraw"]) {
      const request = signedRequest(JSON.stringify({ action, collection: "homepage" }));
      expect((await POST(request)).status).toBe(204);
    }
    expect(fetchMock).toHaveBeenCalledTimes(2);
    for (const [url] of fetchMock.mock.calls) {
      expect(String(url)).toBe("http://127.0.0.1:18445/extension-shield-pilot/homepage");
    }
    expect(vi.mocked(revalidatePath).mock.calls).toEqual([["/"], ["/"]]);
    expect(vi.mocked(revalidateTag).mock.calls).toEqual([["drupal:homepage", { expire: 0 }], ["drupal:homepage", { expire: 0 }]]);
  });

  it("refreshes a basic page by path, and a case study with its index", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(Response.json(openSource))
      .mockResolvedValueOnce(Response.json(honey));
    expect((await POST(signedRequest(JSON.stringify({ action: "publish", collection: "page", path: openSource.path })))).status).toBe(204);
    expect((await POST(signedRequest(JSON.stringify({ action: "publish", collection: "case-study", slug: honey.slug })))).status).toBe(204);
    expect(String(fetchMock.mock.calls[0]?.[0])).toBe(
      "http://127.0.0.1:18445/extension-shield-pilot/page?path=%2Fopen-source%2Fprograms");
    expect(String(fetchMock.mock.calls[1]?.[0])).toBe("http://127.0.0.1:18445/extension-shield-pilot/case-studies/honey");
    expect(vi.mocked(revalidatePath).mock.calls).toEqual([[openSource.path], [honey.path], ["/research/case-studies"]]);
    // The cached reads of what changed expire before the new revision is read.
    expect(vi.mocked(revalidateTag).mock.calls.map(([tag]) => tag)).toEqual([
      `drupal:page:${openSource.path}`, "drupal:pages", "drupal:case-study:honey", "drupal:case-study",
    ]);
  });

  it("rejects a page event with an unsafe or unknown path shape", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch");
    for (const path of ["open-source", "//evil.example", "/Open-Source", "/a/../b", "/x?y=1", "/" + "a".repeat(130)]) {
      expect((await POST(signedRequest(JSON.stringify({ action: "publish", collection: "page", path }))))
        .status).toBe(400);
    }
    expect((await POST(signedRequest(JSON.stringify({ action: "publish", collection: "page", slug: "open-source" }))))
      .status).toBe(400);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("disables the route for the fixture source", async () => {
    vi.stubEnv("CONTENT_SOURCE", "fixture");
    expect((await POST(signedRequest())).status).toBe(404);
    expect(revalidatePath).not.toHaveBeenCalled();
    expect(revalidateTag).not.toHaveBeenCalled();
  });
});
