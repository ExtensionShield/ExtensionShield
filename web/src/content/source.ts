import "server-only";
import { parsePublishedContent, type PublishedContent } from "./contract";
import auditCrx from "./fixtures/guides/audit-crx-zip-before-release.json";

/**
 * Where published content comes from. The app depends on this interface and
 * the contract only, so the CMS behind it can be replaced.
 */
export interface ContentSource {
  readonly name: string;
  listGuideSlugs(): Promise<string[]>;
  getGuide(slug: string): Promise<PublishedContent | null>;
}

/**
 * Approved fixture exported from content already published at the baseline
 * commit (see scripts/export-fixture.mjs). Validated at load, so a malformed
 * fixture fails the build instead of rendering.
 */
const fixtureGuides: ReadonlyMap<string, PublishedContent> = new Map(
  [auditCrx].map((raw) => {
    const c = parsePublishedContent(raw);
    return [c.slug, c] as const;
  }),
);

export const fixtureSource: ContentSource = {
  name: "fixture",
  async listGuideSlugs() {
    return [...fixtureGuides.keys()];
  },
  async getGuide(slug) {
    return fixtureGuides.get(slug) ?? null;
  },
};

/**
 * Pick the source from CONTENT_SOURCE. Only "fixture" exists in this pilot.
 * The Drupal adapter (server-side, read-only account behind origin access
 * controls, published revisions only) is pending; selecting it fails loudly
 * rather than silently falling back.
 */
export function getContentSource(): ContentSource {
  const name = process.env.CONTENT_SOURCE ?? "fixture";
  if (name === "fixture") return fixtureSource;
  throw new Error(`CONTENT_SOURCE=${name} is not implemented in this pilot (Drupal adapter pending)`);
}
