import { afterEach, describe, expect, it, vi } from "vitest";
import { createDrupalSource } from "@/content/drupal";
import guide from "@/content/fixtures/articles/audit-crx-zip-before-release.json";
import research from "@/content/fixtures/articles/chrome-extension-risk-patterns-2026.json";
import homepage from "@/content/fixtures/homepage.json";
import { parsePublishedContent, summarize } from "@/content/contract";

vi.mock("server-only", () => ({}));

const config = {
  DRUPAL_ORIGIN: "http://127.0.0.1:18445",
  DRUPAL_READER_USER: "pilot_reader",
  DRUPAL_READER_PASSWORD: "reader-test-password",
};

afterEach(() => vi.restoreAllMocks());

describe("Drupal content source", () => {
  it("requests the configured origin with scoped credentials and normalizes the contract", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      Response.json({ ...guide, cms_html: "<script>should never enter the renderer</script>" }),
    );
    const source = createDrupalSource(config);
    expect(await source.getArticle("guide", guide.slug)).toEqual(guide);
    expect(fetchMock).toHaveBeenCalledWith(
      new URL(`/extension-shield-pilot/guides/${guide.slug}`, config.DRUPAL_ORIGIN),
      expect.objectContaining({
        // Published reads are cached and tagged; a publish event expires the tag.
        next: { revalidate: 3600, tags: [`drupal:guide:${guide.slug}`] },
        redirect: "error",
        headers: {
          authorization: `Basic ${Buffer.from("pilot_reader:reader-test-password").toString("base64")}`,
          accept: "application/json",
        },
      }),
    );
  });

  it("fills homepage text an older Drupal doesn't hold from the saved copy, and nothing else", async () => {
    const old = { contractVersion: 1, status: "published", collection: "homepage", title: "Old", heroNote: "From Drupal.", featuredHeading: homepage.featuredHeading, featured: homepage.featured, faq: [], steps: [], reviews: [] };
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async () => Response.json(old));
    const home = await createDrupalSource(config).getHomepage();
    expect(home).toMatchObject({ title: "Old", heroNote: "From Drupal.", faq: [], manager: homepage.manager, steps: homepage.steps, reviews: homepage.reviews });
    fetchMock.mockImplementation(async () => Response.json({ ...old, manager: { label: "New", heading: "New heading" } }));
    expect((await createDrupalSource(config).getHomepage())?.manager).toEqual({ label: "New", heading: "New heading" });
    for (const bad of [{}, { ...old, status: "draft" }, { ...old, steps: homepage.steps.slice(1) }]) {
      fetchMock.mockImplementation(async () => Response.json(bad));
      await expect(createDrupalSource(config).getHomepage()).rejects.toThrow();
    }
  });

  it("sends the Cloudflare Access service token with every read of a hosted Drupal", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async () => Response.json(guide));
    const hosted = {
      ...config,
      DRUPAL_ORIGIN: "https://editorial.example.com",
      DRUPAL_ACCESS_CLIENT_ID: "access-id.access",
      DRUPAL_ACCESS_CLIENT_SECRET: "access-test-secret",
    };
    await createDrupalSource(hosted).getArticle("guide", guide.slug);
    await createDrupalSource(hosted).getPreview?.("preview-token").catch(() => null);
    for (const [, init] of fetchMock.mock.calls) {
      expect((init as RequestInit).headers).toMatchObject({
        "cf-access-client-id": "access-id.access",
        "cf-access-client-secret": "access-test-secret",
        authorization: expect.stringMatching(/^Basic /),
      });
    }
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("refuses a hosted Drupal without an Access token, or with half of one", () => {
    expect(() => createDrupalSource({ ...config, DRUPAL_ORIGIN: "https://editorial.example.com" })).toThrow(/DRUPAL_ACCESS_CLIENT_ID/);
    expect(() => createDrupalSource({ ...config, DRUPAL_ACCESS_CLIENT_ID: "only-the-id" })).toThrow(/both/);
    expect(() => createDrupalSource({ ...config, DRUPAL_ORIGIN: "http://extensionshield-drupal-local.ddev.site" })).not.toThrow();
  });

  it("never caches previews or images, which only an editor or a published page may see", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(new Response(null, { status: 404 }));
    const source = createDrupalSource(config);
    await source.getPreview?.("token");
    await source.getMedia?.("0b0d8f8e-3a46-4c55-9d40-3c0b1a7a9f10", "portrait.webp", "token");
    for (const [, init] of fetchMock.mock.calls) {
      expect(init).toMatchObject({ cache: "no-store", headers: expect.objectContaining({ "x-preview-token": "token" }) });
      expect(init).not.toHaveProperty("next");
    }
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("rejects invalid slugs before calling Drupal", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch");
    expect(await createDrupalSource(config).getArticle("guide", "../admin")).toBeNull();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("returns null for a missing guide and surfaces origin authorization failures", async () => {
    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response(null, { status: 404 }))
      .mockResolvedValueOnce(new Response(null, { status: 403 }));
    const source = createDrupalSource(config);
    expect(await source.getArticle("guide", guide.slug)).toBeNull();
    await expect(source.getArticle("guide", guide.slug)).rejects.toThrow(/403/);
  });

  it("retries a transient connection closure once for a published read", async () => {
    const failure = new TypeError("fetch failed", {
      cause: Object.assign(new Error("other side closed"), { code: "UND_ERR_SOCKET" }),
    });
    const fetchMock = vi.spyOn(globalThis, "fetch")
      .mockRejectedValueOnce(failure)
      .mockResolvedValueOnce(Response.json(guide));
    const source = createDrupalSource(config);
    expect(await source.getArticle("guide", guide.slug)).toEqual(guide);
    expect(fetchMock).toHaveBeenCalledTimes(2);

    fetchMock.mockReset().mockRejectedValue(failure);
    await expect(source.getArticle("guide", guide.slug)).rejects.toBe(failure);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it("rejects draft responses, mismatched slugs and untyped blocks", async () => {
    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(Response.json({ ...guide, status: "draft" }))
      .mockResolvedValueOnce(Response.json(guide))
      .mockResolvedValueOnce(Response.json({
        ...guide,
        sections: [{ id: "sample", heading: "Sample", blocks: [{ type: "html", text: "<b>text</b>" }] }],
      }));
    const source = createDrupalSource(config);
    await expect(source.getArticle("guide", guide.slug)).rejects.toThrow(/only published/);
    await expect(source.getArticle("guide", "different-guide")).rejects.toThrow(/different article/);
    await expect(source.getArticle("guide", guide.slug)).rejects.toThrow(/unsupported block/);
  });

  it("reads a research article from the research endpoint and refuses one filed under the other collection", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(Response.json(research))
      .mockResolvedValueOnce(Response.json(guide));
    const source = createDrupalSource(config);
    expect(await source.getArticle("research", research.slug)).toEqual(parsePublishedContent(research));
    expect(String(fetchMock.mock.calls[0]?.[0])).toBe(`${config.DRUPAL_ORIGIN}/extension-shield-pilot/research/${research.slug}`);
    await expect(source.getArticle("research", guide.slug)).rejects.toThrow(/different article/);
  });

  it("validates index entries and rejects a URL with a path or embedded credentials", async () => {
    const entry = summarize(parsePublishedContent(guide));
    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(Response.json([entry]))
      .mockResolvedValueOnce(Response.json([{ ...entry, slug: "../private" }]))
      .mockResolvedValueOnce(Response.json([{ ...entry, path: `/research/${entry.slug}` }]));
    const source = createDrupalSource(config);
    expect(await source.listArticles("guide")).toEqual([entry]);
    await expect(source.listArticles("guide")).rejects.toThrow(/kebab-case/);
    await expect(source.listArticles("guide")).rejects.toThrow(/collection path/);
    for (const DRUPAL_ORIGIN of ["http://127.0.0.1/admin", "http://user:pass@127.0.0.1", "file:///"]) {
      expect(() => createDrupalSource({ ...config, DRUPAL_ORIGIN })).toThrow(/origin/);
    }
  });
});
