import { afterEach, describe, expect, it, vi } from "vitest";
import { createDrupalSource } from "@/content/drupal";
import guide from "@/content/fixtures/guides/audit-crx-zip-before-release.json";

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
    expect(await source.getGuide(guide.slug)).toEqual(guide);
    expect(fetchMock).toHaveBeenCalledWith(
      new URL(`/extension-shield-pilot/guides/${guide.slug}`, config.DRUPAL_ORIGIN),
      expect.objectContaining({
        cache: "no-store",
        redirect: "error",
        headers: {
          authorization: `Basic ${Buffer.from("pilot_reader:reader-test-password").toString("base64")}`,
          accept: "application/json",
        },
      }),
    );
  });

  it("rejects invalid slugs before calling Drupal", async () => {
    const fetchMock = vi.spyOn(globalThis, "fetch");
    expect(await createDrupalSource(config).getGuide("../admin")).toBeNull();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it("returns null for a missing guide and surfaces origin authorization failures", async () => {
    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response(null, { status: 404 }))
      .mockResolvedValueOnce(new Response(null, { status: 403 }));
    const source = createDrupalSource(config);
    expect(await source.getGuide(guide.slug)).toBeNull();
    await expect(source.getGuide(guide.slug)).rejects.toThrow(/403/);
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
    await expect(source.getGuide(guide.slug)).rejects.toThrow(/only published/);
    await expect(source.getGuide("different-guide")).rejects.toThrow(/different guide/);
    await expect(source.getGuide(guide.slug)).rejects.toThrow(/unsupported block/);
  });

  it("validates listed slugs and rejects a URL with a path or embedded credentials", async () => {
    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(Response.json([guide.slug]))
      .mockResolvedValueOnce(Response.json(["../private"]));
    const source = createDrupalSource(config);
    expect(await source.listGuideSlugs()).toEqual([guide.slug]);
    await expect(source.listGuideSlugs()).rejects.toThrow(/Invalid Drupal guide list/);
    for (const DRUPAL_ORIGIN of ["http://127.0.0.1/admin", "http://user:pass@127.0.0.1", "file:///"]) {
      expect(() => createDrupalSource({ ...config, DRUPAL_ORIGIN })).toThrow(/origin/);
    }
  });
});
