import type { Metadata } from "next";
import Image from "next/image";
import { notFound } from "next/navigation";
import { cache, type ReactNode } from "react";
import { ArticleBlocks } from "@/components/ArticleBlocks";
import type { PageContent, PublishedPage, Section } from "@/content/contract";
import { previewFor } from "@/content/preview";
import { getContentSource } from "@/content/source";
import { isResearchTab, OnThisPage, PageTop } from "@/components/PageTop";
import { SideToc } from "@/components/SideToc";
import { pageArt, pageLabel } from "@/components/siteMenu";
import { PreviewBanner } from "@/components/preview/PreviewBanner";
import { serializeJsonLd } from "@/lib/jsonLd";
import { OG_IMAGE, SITE, SITE_NAME, pageTitle } from "@/lib/site";
import styles from "./PageLayout.module.css";

/**
 * Basic pages. Each public path has its own Next.js route, so Drupal can only
 * fill in pages the site already has; it cannot create new URLs.
 */
export const loadPage = cache(async (path: string): Promise<PublishedPage> => {
  const preview = await previewFor("page", path);
  if (preview) return preview.content;
  const page = await getContentSource().getPage(path);
  if (!page) notFound();
  return page;
});

export async function pageMetadata(path: string): Promise<Metadata> {
  return metadataFor(await loadPage(path));
}

export function metadataFor(p: PageContent): Metadata {
  const url = `${SITE}${p.path}`;
  const title = pageTitle(p.searchTitle ?? p.title);
  return {
    title: { absolute: title },
    description: p.description,
    alternates: { canonical: url },
    openGraph: { type: "website", url, title, description: p.description, siteName: SITE_NAME, images: [{ url: OG_IMAGE, width: 1200, height: 630 }] },
    twitter: { card: "summary_large_image", title, description: p.description, images: [OG_IMAGE] },
  };
}

/** Pages that show their "Last updated" date under the heading, as the current site does. */
const SHOWS_UPDATED = new Set(["/privacy-policy", "/terms"]);

/** Legal text keeps its plain lists. */
const PLAIN = SHOWS_UPDATED;

/** From this many sections on, a page lists them beside the text. */
const TOC_FROM = 5;

const formatDate = (iso: string) =>
  new Date(`${iso}T00:00:00Z`).toLocaleDateString("en-US", { year: "numeric", month: "long", day: "numeric", timeZone: "UTC" });

/** Breadcrumb trail for pages below another page. */
const PARENTS: Record<string, { label: string; href: string }[]> = {
  "/open-source/programs": [{ label: "Open source", href: "/open-source" }],
  "/contribute": [{ label: "Open source", href: "/open-source" }],
  "/gsoc/ideas": [
    { label: "Open source", href: "/open-source" },
    { label: "Programs", href: "/open-source/programs" },
  ],
  "/community": [{ label: "Open source", href: "/open-source" }],
  "/research/methodology": [{ label: "Research", href: "/research" }],
  "/chrome-extension-permissions": [{ label: pageLabel("/is-this-chrome-extension-safe"), href: "/is-this-chrome-extension-safe" }],
  "/challenge/nexus-spring-2026": [{ label: "Challenge", href: "/challenge" }],
  "/careers/apply": [{ label: "Careers", href: "/careers" }],
};

/** A page from Drupal (or its fixture), with preview support. */
export async function PageView({
  path,
  structuredData,
  anchorAliases,
  terms = false,
  handle,
  picture,
  extraSections,
  children,
}: {
  path: string;
  /** A picture that explains the page, shown above its text. */
  picture?: ReactNode;
  /** A short name shown under the page title, such as the founder's handle on About. */
  handle?: string;
  /** Sections kept in git and shown after the CMS sections, such as the credits on Open Source. */
  extraSections?: Section[];
  /** Extra schema.org data built from the page, such as a glossary's terms. */
  structuredData?: (page: PageContent) => object;
  /** Show the sections as a grid of short cards, as the glossary does. */
  terms?: boolean;
  /** Older anchor names keyed by section ID or related link href. */
  anchorAliases?: Record<string, string>;
  children?: ReactNode;
}) {
  const loaded = await loadPage(path);
  const p = extraSections?.length ? { ...loaded, sections: [...loaded.sections, ...extraSections] } : loaded;
  return (
    <>
      <PreviewBanner path={p.path} />
      <PageBody page={p} structuredData={structuredData} anchorAliases={anchorAliases} terms={terms} handle={handle} picture={picture}>
        {children}
      </PageBody>
    </>
  );
}

/** The page layout for any page content, from Drupal or from git. */
export function PageBody({
  page: p,
  structuredData,
  anchorAliases = {},
  terms = false,
  handle,
  picture,
  children,
}: {
  page: PageContent;
  structuredData?: (page: PageContent) => object;
  anchorAliases?: Record<string, string>;
  terms?: boolean;
  handle?: string;
  picture?: ReactNode;
  children?: ReactNode;
}) {
  const parents = PARENTS[p.path] ?? [];
  const toc = !terms && p.sections.length >= TOC_FROM ? p.sections.map(({ id, heading }) => ({ id, heading })) : [];
  const tab = isResearchTab(p.path) ? p.path : undefined;
  // Every page's trail starts at Home, as on the current site.
  const trail = [{ label: "Home", href: "/" }, ...parents, { label: p.title, href: p.path }];
  const schema = {
    "@context": "https://schema.org",
    "@type": "WebPage",
    name: p.title,
    description: p.description,
    url: `${SITE}${p.path}`,
    dateModified: p.dateModified,
    breadcrumb: {
      "@type": "BreadcrumbList",
      itemListElement: trail.map((c, i) => ({ "@type": "ListItem", position: i + 1, name: c.label, item: `${SITE}${c.href}` })),
    },
  };
  return (
    <article>
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: serializeJsonLd(schema) }} />
      {structuredData && (
        <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: serializeJsonLd(structuredData(p)) }} />
      )}
      <PageTop
        crumbs={parents.length > 0 && !tab ? trail.slice(0, -1) : []}
        kicker={p.eyebrow}
        title={p.title}
        art={pageArt(p.path)}
        tab={tab}
        image={
          p.image && (
            <Image
              className={styles.image}
              src={p.image.src}
              alt={p.image.alt}
              width={p.image.width}
              height={p.image.height}
              sizes="(min-width: 720px) 220px, 160px"
              priority
              unoptimized={p.image.src.startsWith("/_web/media/")}
            />
          )
        }
      >
        {handle && <p className={styles.handle}>{handle}</p>}
        {SHOWS_UPDATED.has(p.path) && (
          <p className={styles.updated}>
            Last updated: <time dateTime={p.dateModified}>{formatDate(p.dateModified)}</time>
          </p>
        )}
        {p.intro.map((text, i) => (
          <p key={i} className={styles.intro}>
            {text}
          </p>
        ))}
      </PageTop>
      <div className={toc.length > 0 ? styles.columns : styles.single}>
        {picture && <div className={styles.full}>{picture}</div>}
        <div className={styles.body} data-terms={terms || undefined}>
          {toc.length > 0 && <OnThisPage sections={toc} />}
          {p.sections.map((s) => (
            <section key={s.id} id={s.id} className={styles.section}>
              {anchorAliases[s.id] && <span id={anchorAliases[s.id]} aria-hidden="true" />}
              <h2>{s.heading}</h2>
              <div className={styles.content} data-plain={PLAIN.has(p.path) || undefined}>
                <ArticleBlocks blocks={s.blocks} />
              </div>
            </section>
          ))}
          {children}
          {p.internalLinks.length > 0 && (
            <nav className={styles.related} aria-label="Related pages">
              {p.internalLinks.map((l) => (
                <a key={l.href} href={l.href} id={anchorAliases[l.href]}>
                  {l.label} <span aria-hidden="true">→</span>
                </a>
              ))}
            </nav>
          )}
        </div>
        {toc.length > 0 && <SideToc sections={toc} />}
      </div>
    </article>
  );
}
