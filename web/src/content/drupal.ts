import "server-only";
import { isGuideSlug, parsePublishedContent } from "./contract";
import type { ContentSource } from "./source";

export function createDrupalSource(env: Record<string, string | undefined>): ContentSource {
  const { DRUPAL_ORIGIN, DRUPAL_READER_USER, DRUPAL_READER_PASSWORD } = env;
  if (!DRUPAL_ORIGIN || !DRUPAL_READER_USER || !DRUPAL_READER_PASSWORD) {
    throw new Error("Drupal origin and reader credentials are required");
  }

  const origin = URL.parse(DRUPAL_ORIGIN);
  if (
    !origin || !["http:", "https:"].includes(origin.protocol) ||
    origin.username || origin.password || origin.pathname !== "/" || origin.search || origin.hash
  ) {
    throw new Error("DRUPAL_ORIGIN must be an HTTP(S) origin");
  }

  const base = origin.origin;
  const authorization = `Basic ${Buffer.from(`${DRUPAL_READER_USER}:${DRUPAL_READER_PASSWORD}`).toString("base64")}`;
  const endpoint = "/extension-shield-pilot/guides";

  function request(suffix = "") {
    return fetch(new URL(endpoint + suffix, base), {
      headers: { authorization, accept: "application/json" },
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.timeout(5000),
    });
  }

  return {
    name: "drupal",
    async listGuideSlugs() {
      const response = await request();
      if (!response.ok) throw new Error(`Drupal guide list returned HTTP ${response.status}`);
      const slugs: unknown = await response.json();
      if (!Array.isArray(slugs) || !slugs.every(isGuideSlug)) throw new Error("Invalid Drupal guide list");
      return slugs;
    },
    async getGuide(slug) {
      if (!isGuideSlug(slug)) return null;
      const response = await request(`/${slug}`);
      if (response.status === 404) return null;
      if (!response.ok) throw new Error(`Drupal guide lookup returned HTTP ${response.status}`);
      const guide = parsePublishedContent(await response.json());
      if (guide.slug !== slug) throw new Error("Drupal returned a different guide");
      return guide;
    },
  };
}
