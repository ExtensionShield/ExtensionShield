import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { cache } from "react";
import { ArticleBlocks } from "@/components/ArticleBlocks";
import { getContentSource } from "@/content/source";
import type { PublishedContent } from "@/content/contract";
import { serializeJsonLd } from "@/lib/jsonLd";
import { OG_IMAGE, SITE, SITE_NAME, pageTitle } from "@/lib/site";

type Params = { slug: string };

export const dynamicParams = true;

// Only the fixture has a build-time slug list. Drupal needs an on-demand
// route, including a fresh lookup on each request to a previously missing slug.
export const generateStaticParams = process.env.CONTENT_SOURCE === "drupal"
  ? undefined
  : async (): Promise<Params[]> => (await getContentSource().listGuideSlugs()).map((slug) => ({ slug }));

const load = cache(async (slug: string): Promise<PublishedContent> => {
  const guide = await getContentSource().getGuide(slug);
  if (!guide) notFound();
  return guide;
});

export async function generateMetadata({ params }: { params: Promise<Params> }): Promise<Metadata> {
  const g = await load((await params).slug);
  const url = `${SITE}${g.path}`;
  const title = pageTitle(g.title);
  return {
    title: { absolute: title },
    description: g.description,
    alternates: { canonical: url },
    openGraph: {
      type: "article",
      url,
      title,
      description: g.description,
      siteName: SITE_NAME,
      images: [{ url: OG_IMAGE, width: 1200, height: 630 }],
      publishedTime: g.datePublished,
      modifiedTime: g.dateModified,
    },
    twitter: { card: "summary_large_image", title, description: g.description, images: [OG_IMAGE] },
  };
}

const formatDate = (iso: string) =>
  new Date(`${iso}T00:00:00Z`).toLocaleDateString("en-US", { year: "numeric", month: "long", day: "numeric", timeZone: "UTC" });

function articleSchema(g: PublishedContent) {
  const organization = {
    "@type": "Organization",
    name: SITE_NAME,
    url: SITE,
    logo: { "@type": "ImageObject", url: OG_IMAGE },
  };
  const author = g.author
    ? {
        "@type": "Person",
        name: g.author.name,
        ...(g.author.url ? { url: g.author.url } : {}),
        ...(g.author.jobTitle ? { jobTitle: g.author.jobTitle } : {}),
        ...(g.author.sameAs?.length ? { sameAs: g.author.sameAs } : {}),
      }
    : organization;
  const article = {
    "@context": "https://schema.org",
    "@type": "TechArticle",
    headline: g.title,
    description: g.description,
    datePublished: g.datePublished,
    dateModified: g.dateModified,
    mainEntityOfPage: { "@type": "WebPage", "@id": `${SITE}${g.path}` },
    image: OG_IMAGE,
    author,
    publisher: organization,
    ...(g.sources.length
      ? {
          citation: g.sources.map((s) => ({
            "@type": "CreativeWork",
            name: s.title,
            ...(s.url ? { url: s.url } : {}),
            ...(s.publisher ? { publisher: { "@type": "Organization", name: s.publisher } } : {}),
          })),
        }
      : {}),
  };
  const faq = g.faq.length
    ? {
        "@context": "https://schema.org",
        "@type": "FAQPage",
        mainEntity: g.faq.map((f) => ({ "@type": "Question", name: f.q, acceptedAnswer: { "@type": "Answer", text: f.a } })),
      }
    : null;
  return faq ? [article, faq] : article;
}

export default async function GuidePage({ params }: { params: Promise<Params> }) {
  const g = await load((await params).slug);
  const toc = g.sections.length >= 4 ? g.sections : [];

  return (
    <article className="container article">
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: serializeJsonLd(articleSchema(g)) }} />

      <nav className="crumbs" aria-label="Breadcrumb">
        <a href="/guides">Guides</a>
        <span aria-hidden="true">/</span>
        <span>{g.category}</span>
      </nav>

      <header className="article-head">
        <p className="meta">
          {g.category} · <time dateTime={g.datePublished}>{formatDate(g.datePublished)}</time>
          {g.readingTimeMinutes ? <> · {g.readingTimeMinutes} min read</> : null}
        </p>
        <h1>{g.title}</h1>
        <p className="standfirst">{g.description}</p>
        {g.author && (
          <p className="byline">
            By{" "}
            <a href="/about" rel="author">
              {g.author.name}
            </a>
            {g.author.jobTitle && <span>, {g.author.jobTitle}</span>}
          </p>
        )}
        {g.dateModified !== g.datePublished && (
          <p className="updated">
            Last updated <time dateTime={g.dateModified}>{formatDate(g.dateModified)}</time>
          </p>
        )}
      </header>

      {g.keyFindings.length > 0 && (
        <aside className="key-findings" aria-label="In short">
          <h2>In short</h2>
          <ul>
            {g.keyFindings.map((k, i) => (
              <li key={i}>{k}</li>
            ))}
          </ul>
        </aside>
      )}

      {toc.length > 0 && (
        <nav className="toc" aria-label="On this page">
          <h2>On this page</h2>
          <ol>
            {toc.map((s) => (
              <li key={s.id}>
                <a href={`#${s.id}`}>{s.heading}</a>
              </li>
            ))}
          </ol>
        </nav>
      )}

      <div className="prose">
        {g.sections.map((s) => (
          <section key={s.id} id={s.id}>
            <h2>{s.heading}</h2>
            <ArticleBlocks blocks={s.blocks} />
          </section>
        ))}
      </div>

      {g.faq.length > 0 && (
        <section className="faq" aria-labelledby="faq-title">
          <h2 id="faq-title">Frequently asked questions</h2>
          <dl>
            {g.faq.map((f, i) => (
              <div key={i}>
                <dt>{f.q}</dt>
                <dd>{f.a}</dd>
              </div>
            ))}
          </dl>
        </section>
      )}

      {g.sources.length > 0 && (
        <section className="sources" aria-labelledby="sources-title">
          <h2 id="sources-title">Sources</h2>
          <ol>
            {g.sources.map((s, i) => (
              <li key={i}>
                {s.url ? (
                  <a href={s.url} target="_blank" rel="noopener noreferrer">
                    {s.title}
                  </a>
                ) : (
                  s.title
                )}
                {s.publisher && <span className="muted"> · {s.publisher}</span>}
                {s.date && <span className="muted"> ({s.date})</span>}
              </li>
            ))}
          </ol>
        </section>
      )}

      <p className="cta">
        <a className="button" href="/scan">
          Scan an extension with ExtensionShield
        </a>
      </p>

      {g.internalLinks.length > 0 && (
        <section className="related" aria-labelledby="related-title">
          <h2 id="related-title">Related pages</h2>
          <ul>
            {g.internalLinks.map((l) => (
              <li key={l.href}>
                <a href={l.href}>{l.label}</a>
              </li>
            ))}
          </ul>
        </section>
      )}
    </article>
  );
}
