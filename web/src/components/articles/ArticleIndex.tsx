import type { Metadata } from "next";
import { collectionIndexPath, type Collection } from "@/content/contract";
import { getContentSource } from "@/content/source";
import { OG_IMAGE, SITE, SITE_NAME, pageTitle } from "@/lib/site";
import { PageArt } from "../PageArt";
import { PageTop } from "../PageTop";
import { Icon } from "../report/Icons";
import { pageArt } from "../siteMenu";
import page from "../pages/PageLayout.module.css";
import { articleArt } from "./articleArt";
import styles from "./ArticleIndex.module.css";

export interface IndexCopy {
  title: string;
  description: string;
  heading: string;
  intro: string;
  /** Small label above the heading. */
  eyebrow: string;
}

/** Card copy kept with the index page, keyed by article slug, when it differs from the article's description. */
export type CardCopy = Record<string, { label?: string; title?: string; subtitle?: string; text: string }>;

const formatMonth = (iso: string) =>
  new Date(`${iso}T00:00:00Z`).toLocaleDateString("en-US", { year: "numeric", month: "long", timeZone: "UTC" });

export function indexMetadata(collection: Collection, copy: IndexCopy): Metadata {
  const url = `${SITE}${collectionIndexPath(collection)}`;
  const title = pageTitle(copy.title);
  return {
    title: { absolute: title },
    description: copy.description,
    alternates: { canonical: url },
    openGraph: { type: "website", url, title, description: copy.description, siteName: SITE_NAME, images: [{ url: OG_IMAGE, width: 1200, height: 630 }] },
    twitter: { card: "summary_large_image", title, description: copy.description, images: [OG_IMAGE] },
  };
}

export async function ArticleIndex({
  collection,
  copy,
  cards = {},
  firstFinding = false,
}: {
  collection: Collection;
  copy: IndexCopy;
  cards?: CardCopy;
  /** Show each article's first key finding under its description. */
  firstFinding?: boolean;
}) {
  const source = getContentSource();
  const articles = await source.listArticles(collection);
  const findings = firstFinding
    ? new Map(await Promise.all(articles.map(async (a) => [a.slug, (await source.getArticle(collection, a.slug))?.keyFindings[0]] as const)))
    : new Map<string, string | undefined>();
  return (
    <div className={styles.index}>
      <PageTop kicker={copy.eyebrow} title={copy.heading} art={pageArt(collectionIndexPath(collection))} tab={collectionIndexPath(collection)}>
        <p className={page.intro}>{copy.intro}</p>
      </PageTop>
      <div className={styles.below}>
        {articles.length > 0 ? (
          <ul className={styles.list}>
            {articles.map((a, i) => {
              const card = cards[a.slug];
              const finding = findings.get(a.slug);
              const art = articleArt(collection, a.slug);
              // Up to three articles each take the full width; of a longer list, the newest does.
              const wide = articles.length <= 3 || (i === 0 && articles.length % 2 === 1);
              return (
                <li key={a.slug} data-wide={wide || undefined}>
                  <a href={a.path} className={styles.card}>
                    {wide && <span className={styles.art}><PageArt icons={art} /></span>}
                    <span className={styles.icon} aria-hidden="true"><Icon name={art[1]} size={22} /></span>
                    <span className={styles.text}>
                      <span className={styles.meta}>
                        {card?.label ?? a.category} · <time dateTime={a.datePublished}>{formatMonth(a.datePublished)}</time>
                        {a.readingTimeMinutes ? <> · {a.readingTimeMinutes} min read</> : null}
                      </span>
                      <strong className={styles.title}>{card?.title ?? a.title}</strong>
                      {card?.subtitle && <span className={styles.subtitle}>{card.subtitle}</span>}
                      <span className={styles.description}>{card?.text ?? a.description}</span>
                      {finding && <span className={styles.finding}>{finding}</span>}
                    </span>
                    <span className={styles.arrow} aria-hidden="true">→</span>
                  </a>
                </li>
              );
            })}
          </ul>
        ) : (
          <p className={styles.empty}>Nothing is published here yet.</p>
        )}
        <p className={styles.cta}>
          <a className="button" href="/scan">Scan an extension with ExtensionShield</a>
        </p>
      </div>
    </div>
  );
}
