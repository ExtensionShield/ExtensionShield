import "server-only";
import {
  byNewest,
  parseHomepageContent,
  parsePublishedContent,
  parsePublishedPage,
  summarize,
  type ArticleSummary,
  type Collection,
  type HomepageContent,
  type PageSummary,
  type PublishedContent,
  type Preview,
  type PublishedPage,
} from "./contract";
import { createDrupalSource } from "./drupal";
import homepage from "./fixtures/homepage.json";
import auditCrx from "./fixtures/articles/audit-crx-zip-before-release.json";
import supplyChain from "./fixtures/articles/browser-extension-supply-chain-attacks.json";
import stealData from "./fixtures/articles/can-chrome-extensions-steal-data.json";
import allowlist from "./fixtures/articles/chrome-extension-allowlist-policy.json";
import manifestV3 from "./fixtures/articles/manifest-v3-extension-security.json";
import riskPatterns from "./fixtures/articles/chrome-extension-risk-patterns-2026.json";
import ratings from "./fixtures/articles/chrome-web-store-ratings-do-not-prove-extension-safety.json";
import honey from "./fixtures/articles/honey.json";
import fakeAdBlockers from "./fixtures/articles/fake-ad-blockers.json";
import openSource from "./fixtures/pages/open-source.json";
import programs from "./fixtures/pages/open-source--programs.json";
import contribute from "./fixtures/pages/contribute.json";
import gsocIdeas from "./fixtures/pages/gsoc--ideas.json";
import community from "./fixtures/pages/community.json";
import about from "./fixtures/pages/about.json";
import privacyPolicy from "./fixtures/pages/privacy-policy.json";
import terms from "./fixtures/pages/terms.json";
import freeScanner from "./fixtures/pages/free-extension-scanner.json";
import isItSafe from "./fixtures/pages/is-this-chrome-extension-safe.json";
import permissions from "./fixtures/pages/chrome-extension-permissions.json";
import extensionSecurity from "./fixtures/pages/extension-security.json";
import governance from "./fixtures/pages/extension-governance.json";
import glossary from "./fixtures/pages/glossary.json";
import careers from "./fixtures/pages/careers.json";
import nexusSpring2026 from "./fixtures/pages/challenge--nexus-spring-2026.json";
import challenge from "./fixtures/pages/challenge.json";
import careersApply from "./fixtures/pages/careers--apply.json";

/**
 * Where published content comes from. The app depends on this interface and
 * the contract only, so the CMS behind it can be replaced.
 */
export interface ContentSource {
  readonly name: string;
  getHomepage(): Promise<HomepageContent | null>;
  /** Index entries for one collection, newest first. */
  listArticles(collection: Collection): Promise<ArticleSummary[]>;
  /** A published article, or null when the slug is not published in that collection. */
  getArticle(collection: Collection, slug: string): Promise<PublishedContent | null>;
  /** A published basic page, or null when nothing is published at that path. */
  getPage(path: string): Promise<PublishedPage | null>;
  /** Every published basic page, for the sitemap. */
  listPages(): Promise<PageSummary[]>;
  /**
   * One saved revision for an editor's "Preview on website", by signed token.
   * Only the Drupal source supports it.
   */
  getPreview?(token: string): Promise<Preview | null>;
  /**
   * An uploaded image used by published content, or by the revision a valid
   * preview token names. Null when it is not, or does not exist.
   */
  getMedia?(id: string, name: string, previewToken?: string): Promise<Response | null>;
}

/**
 * Approved fixtures exported from the articles published on the current site
 * (see scripts/export-fixture.mjs). Validated at load, so a malformed fixture
 * fails the build instead of rendering.
 */
const fixtureArticles: readonly PublishedContent[] = [
  auditCrx, supplyChain, stealData, allowlist, manifestV3, riskPatterns, ratings, honey, fakeAdBlockers,
].map((raw) => parsePublishedContent(raw));

/** Basic pages, first extracted from the current site; bundled for Drupal by scripts/bundle-pages.mjs. */
const fixturePages: readonly PublishedPage[] = [
  openSource, programs, contribute, gsocIdeas, community, about, privacyPolicy, terms,
  freeScanner, isItSafe, permissions, extensionSecurity, governance, glossary, careers, nexusSpring2026,
  challenge, careersApply,
].map((raw) => parsePublishedPage(raw));

export const fixtureSource: ContentSource = {
  name: "fixture",
  async getHomepage() {
    return parseHomepageContent(homepage);
  },
  async listArticles(collection) {
    return fixtureArticles.filter((a) => a.collection === collection).map(summarize).sort(byNewest);
  },
  async getArticle(collection, slug) {
    return fixtureArticles.find((a) => a.collection === collection && a.slug === slug) ?? null;
  },
  async getPage(path) {
    return fixturePages.find((p) => p.path === path) ?? null;
  },
  async listPages() {
    return fixturePages.map(({ path, dateModified }) => ({ path, dateModified }));
  },
};

export function getContentSource(): ContentSource {
  const name = process.env.CONTENT_SOURCE ?? "fixture";
  if (name === "fixture") return fixtureSource;
  if (name === "drupal") return createDrupalSource(process.env);
  throw new Error("CONTENT_SOURCE must be fixture or drupal");
}
