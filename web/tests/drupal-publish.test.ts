import { createHmac } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { revalidatePath } from "next/cache";
import { POST } from "../app/api/drupal/publish/route";
import guide from "@/content/fixtures/guides/audit-crx-zip-before-release.json";

vi.mock("server-only", () => ({}));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn() }));

const secret = "local-integration-test-secret-0123456789";
const event = JSON.stringify({ action: "publish", slug: guide.slug });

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
});

describe("Drupal publish hook", () => {
  it("rejects unsigned, tampered and expired events without contacting Drupal", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch");
    const unsigned = new Request("http://localhost/api/drupal/publish", { method: "POST", body: event });
    const tampered = new Request(unsigned.url, {
      method: "POST",
      body: JSON.stringify({ action: "withdraw", slug: guide.slug }),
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
      "broken json", " ".repeat(1025), '{"action":"publish","slug":"../admin"}',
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
    expect((await POST(signedRequest(JSON.stringify({ action: "withdraw", slug: guide.slug })))).status).toBe(204);
    expect((await POST(signedRequest(event, -10))).status).toBe(204);
    expect(fetchMock).toHaveBeenCalledTimes(3);
    for (const [url] of fetchMock.mock.calls) {
      expect(String(url)).toBe(`http://127.0.0.1:18445/extension-shield-pilot/guides/${guide.slug}`);
    }
    expect(vi.mocked(revalidatePath).mock.calls).toEqual([[guide.path], [guide.path], [guide.path]]);
  });

  it("reports a retryable response when the current revision cannot be read", async () => {
    vi.spyOn(console, "error").mockImplementation(() => {});
    vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(null, { status: 503 }));
    expect((await POST(signedRequest())).status).toBe(502);
    expect(revalidatePath).not.toHaveBeenCalled();
  });

  it("disables the route for the fixture source", async () => {
    vi.stubEnv("CONTENT_SOURCE", "fixture");
    expect((await POST(signedRequest())).status).toBe(404);
    expect(revalidatePath).not.toHaveBeenCalled();
  });
});
