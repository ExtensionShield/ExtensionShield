import "server-only";
import basicPagePaths from "../../drupal/extension_shield_pilot/basic-page-paths.json";
import manifest from "../../edge/routing-manifest.json";
import { COLLECTIONS, collectionIndexPath, type Collection } from "@/content/contract";
import { METHODOLOGY } from "@/content/methodology";
import { getContentSource } from "@/content/source";
import { SITE } from "./site";

/**
 * The sitemap is generated from published content only: a draft, a withdrawn
 * entry or a path Drupal does not publish can never be listed. Each section is
 * its own file under /sitemaps/, listed by the index at /sitemap.xml.
 */
export interface Entry {
  path: string;
  lastmod?: string;
}

/** Indexable pages that are not CMS content: the homepage and the scanner. */
const APP_PATHS = ["/", "/scan", "/scan/upload"] as const;

/** A page the routing manifest marks noindex, such as the careers form, is never listed. */
const noindex = (path: string) => manifest.noindex.some((p) => path === p || path.startsWith(`${p}/`));

/** Pages this site keeps in git rather than in the CMS. */
const GIT_PAGES = [METHODOLOGY];

export const SECTIONS = {
  async pages(): Promise<Entry[]> {
    const cms = await getContentSource().listPages();
    return [...cms.filter((p) => basicPagePaths.includes(p.path) && !noindex(p.path)), ...GIT_PAGES]
      .map((p) => ({ path: p.path, lastmod: p.dateModified }));
  },
  async articles(): Promise<Entry[]> {
    const source = getContentSource();
    const entries: Entry[] = [];
    for (const collection of Object.keys(COLLECTIONS) as Collection[]) {
      const items = await source.listArticles(collection);
      if (!items.length) continue;
      const newest = items.map((a) => a.dateModified).sort().at(-1);
      entries.push({ path: collectionIndexPath(collection), lastmod: newest });
      entries.push(...items.map((a) => ({ path: a.path, lastmod: a.dateModified })));
    }
    return entries;
  },
  async app(): Promise<Entry[]> {
    return APP_PATHS.map((path) => ({ path }));
  },
} as const;

export type SectionName = keyof typeof SECTIONS;
export const isSection = (v: string): v is SectionName => Object.hasOwn(SECTIONS, v);

const escape = (s: string) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

export const xmlResponse = (body: string) =>
  new Response(`<?xml version="1.0" encoding="UTF-8"?>\n${body}\n`, {
    headers: { "content-type": "application/xml; charset=utf-8", "cache-control": "public, max-age=0, s-maxage=300" },
  });

export function urlset(entries: Entry[]): string {
  const urls = entries.map(
    (e) => `  <url><loc>${escape(SITE + e.path)}</loc>${e.lastmod ? `<lastmod>${e.lastmod}</lastmod>` : ""}</url>`,
  );
  return `<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${urls.join("\n")}\n</urlset>`;
}

export function sitemapIndex(sections: { name: string; lastmod?: string }[]): string {
  const items = sections.map(
    (s) => `  <sitemap><loc>${SITE}/sitemaps/${s.name}.xml</loc>${s.lastmod ? `<lastmod>${s.lastmod}</lastmod>` : ""}</sitemap>`,
  );
  return `<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${items.join("\n")}\n</sitemapindex>`;
}
