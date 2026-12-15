import { afterEach, expect, it, vi } from "vitest";
import { GET, POST } from "../app/api/preview/route";
import { signPreviewToken } from "@/content/preview-token";

const { enable, setCookie, getPreview } = vi.hoisted(() => ({
  enable: vi.fn(),
  setCookie: vi.fn(),
  getPreview: vi.fn(),
}));
vi.mock("next/headers", () => ({
  draftMode: async () => ({ enable }),
  cookies: async () => ({ set: setCookie }),
}));
vi.mock("@/content/preview", () => ({ PREVIEW_COOKIE: "es_preview" }));
vi.mock("@/content/source", () => ({ getContentSource: () => ({ getPreview }) }));

const url = "https://preview.example.test/api/preview";
afterEach(() => {
  vi.unstubAllEnvs();
  vi.resetAllMocks();
});

it("serves a private bootstrap and declines tokens in request URLs", async () => {
  const page = GET(new Request(url));
  expect(page.headers.get("referrer-policy")).toBe("no-referrer");
  expect(page.headers.get("cache-control")).toBe("private, no-store");
  expect(await page.text()).toContain('src="/_web/open-preview.js"');
  const old = GET(new Request(`${url}?token=example`));
  expect(old.status).toBe(401);
  expect(await old.text()).not.toContain("token=example");
  expect(getPreview).not.toHaveBeenCalled();
});

it("exchanges the token in a header and returns only the approved path", async () => {
  const secret = "test-preview-secret-with-over-32-characters";
  vi.stubEnv("DRUPAL_PREVIEW_SECRET", secret);
  vi.stubEnv("PREVIEW_HOST", "preview.example.test");
  const token = signPreviewToken({ nid: 1, vid: 2, exp: Math.floor(Date.now() / 1000) + 600 }, secret);
  getPreview.mockResolvedValue({ path: "/guides/local-preview" });
  const publicResponse = await POST(new Request(url, { method: "POST", headers: { "X-Preview-Token": token } }));
  expect(publicResponse.status).toBe(401);
  expect(getPreview).not.toHaveBeenCalled();
  const response = await POST(new Request(url, {
    method: "POST",
    headers: { "X-Preview-Token": token, "X-ES-Preview-Host": "preview.example.test" },
  }));
  expect(response.headers.get("referrer-policy")).toBe("no-referrer");
  expect(await response.json()).toEqual({ path: "/guides/local-preview" });
  expect(getPreview).toHaveBeenCalledWith(token);
  expect(enable).toHaveBeenCalledOnce();
  expect(setCookie).toHaveBeenCalledWith("es_preview", token, expect.objectContaining({ httpOnly: true, secure: true }));
});
