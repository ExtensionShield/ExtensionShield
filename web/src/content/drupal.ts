import "server-only";
import {
  COLLECTION_API,
  byNewest,
  isGuideSlug,
  isPagePath,
  parseArticleIndex,
  parseHomepageContent,
  parsePageIndex,
  parsePublishedContent,
  parsePublishedPage,
  parsePreview,
} from "./contract";
import type { Collection } from "./contract";
import type { ContentSource } from "./source";
import homepage from "./fixtures/homepage.json";

/**
 * Published reads are cached by Next.js under these tags for up to an hour,
 * so a slow or restarting Drupal does not reach visitors. A publish event
 * expires the tags of what changed (app/api/drupal/publish). Previews and
 * images are never cached here.
 */
export const drupalTags = {
  homepage: "drupal:homepage",
  pages: "drupal:pages",
  page: (path: string) => `drupal:page:${path}`,
  collection: (collection: Collection) => `drupal:${collection}`,
  article: (collection: Collection, slug: string) => `drupal:${collection}:${slug}`,
};
const PUBLISHED_TTL_SECONDS = 3600;

/**
 * Homepage text that Drupal doesn't hold yet, because its update or
 * pilot/homepage.php hasn't run, comes from the saved copy, so the page never
 * breaks between the two deploys. A new list is empty until then, so an empty
 * one counts as missing, except the questions, which an editor may remove.
 * Everything else Drupal sends wins.
 */
const withSavedHome = (sent: unknown) =>
  sent && typeof sent === "object" && "contractVersion" in sent && "status" in sent
    ? { ...homepage, ...Object.fromEntries(Object.entries(sent).filter(([key, v]) => key === "faq" || (v != null && !(Array.isArray(v) && !v.length)))) }
    : sent;

/** A Drupal origin on this machine or in DDEV, which needs no Cloudflare Access token. */
function isLocalOrigin(hostname: string) {
  return ["localhost", "127.0.0.1", "[::1]"].includes(hostname) ||
    hostname.endsWith(".localhost") || hostname.endsWith(".ddev.site");
}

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

  // A hosted Drupal sits behind Cloudflare Access, so every read also carries
  // the Access service token. Both values or neither; a hosted origin needs them.
  const { DRUPAL_ACCESS_CLIENT_ID: accessId, DRUPAL_ACCESS_CLIENT_SECRET: accessSecret } = env;
  if (Boolean(accessId) !== Boolean(accessSecret)) {
    throw new Error("Set both DRUPAL_ACCESS_CLIENT_ID and DRUPAL_ACCESS_CLIENT_SECRET, or neither");
  }
  if (!accessId && !isLocalOrigin(origin.hostname)) {
    throw new Error("A hosted DRUPAL_ORIGIN needs DRUPAL_ACCESS_CLIENT_ID and DRUPAL_ACCESS_CLIENT_SECRET");
  }
  const access: Record<string, string> = accessId && accessSecret
    ? { "cf-access-client-id": accessId, "cf-access-client-secret": accessSecret }
    : {};

  const base = origin.origin;
  const authorization = `Basic ${Buffer.from(`${DRUPAL_READER_USER}:${DRUPAL_READER_PASSWORD}`).toString("base64")}`;
  const endpoint = "/extension-shield-pilot";

  /** A published read (cached under `tags`), or an uncached one (`tags` omitted). */
  async function request(suffix: string, tags?: string[], extraHeaders: Record<string, string> = {}) {
    const url = new URL(endpoint + suffix, base);
    const options: RequestInit = {
      headers: { ...access, authorization, accept: "application/json", ...extraHeaders },
      redirect: "error",
      ...(tags ? { next: { revalidate: PUBLISHED_TTL_SECONDS, tags } } : { cache: "no-store" }),
    };
    const read = () => fetch(url, { ...options, signal: AbortSignal.timeout(5000) });
    try {
      return await read();
    } catch (error) {
      const cause = error instanceof TypeError ? error.cause : undefined;
      const closedConnection = cause instanceof Error && "code" in cause &&
        (cause.code === "UND_ERR_SOCKET" || cause.code === "ECONNRESET");
      if (!closedConnection && !(error instanceof DOMException && error.name === "TimeoutError")) throw error;
      return read();
    }
  }

  return {
    name: "drupal",
    async getHomepage() {
      const response = await request("/homepage", [drupalTags.homepage]);
      if (response.status === 404) return null;
      if (!response.ok) throw new Error(`Drupal homepage lookup returned HTTP ${response.status}`);
      return parseHomepageContent(withSavedHome(await response.json()));
    },
    async listArticles(collection) {
      const response = await request(`/${COLLECTION_API[collection]}`, [drupalTags.collection(collection)]);
      if (!response.ok) throw new Error(`Drupal ${collection} index returned HTTP ${response.status}`);
      return parseArticleIndex(await response.json(), collection).sort(byNewest);
    },
    async getArticle(collection, slug) {
      if (!isGuideSlug(slug)) return null;
      const response = await request(`/${COLLECTION_API[collection]}/${slug}`, [drupalTags.article(collection, slug)]);
      if (response.status === 404) return null;
      if (!response.ok) throw new Error(`Drupal ${collection} lookup returned HTTP ${response.status}`);
      const article = parsePublishedContent(await response.json());
      if (article.slug !== slug || article.collection !== collection) throw new Error("Drupal returned a different article");
      return article;
    },
    async getPreview(token) {
      const response = await request("/preview", undefined, { "x-preview-token": token });
      if (response.status === 403 || response.status === 404) return null;
      if (!response.ok) throw new Error(`Drupal preview returned HTTP ${response.status}`);
      const preview = await response.json();
      return parsePreview(preview?.kind === "homepage" ? { ...preview, content: withSavedHome(preview.content) } : preview);
    },
    async getPage(path) {
      if (!isPagePath(path)) return null;
      const response = await request(`/page?${new URLSearchParams({ path })}`, [drupalTags.page(path)]);
      if (response.status === 404) return null;
      if (!response.ok) throw new Error(`Drupal page lookup returned HTTP ${response.status}`);
      const page = parsePublishedPage(await response.json());
      if (page.path !== path) throw new Error("Drupal returned a different page");
      return page;
    },
    async listPages() {
      const response = await request("/pages", [drupalTags.pages]);
      if (!response.ok) throw new Error(`Drupal page index returned HTTP ${response.status}`);
      return parsePageIndex(await response.json());
    },
    async getMedia(id, name, previewToken) {
      const response = await request(
        `/media/${encodeURIComponent(id)}/${encodeURIComponent(name)}`,
        undefined,
        previewToken ? { "x-preview-token": previewToken } : {},
      );
      if (response.status === 404 || response.status === 403) return null;
      if (!response.ok) throw new Error(`Drupal media lookup returned HTTP ${response.status}`);
      return response;
    },
  };
}
