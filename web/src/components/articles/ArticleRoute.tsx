import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { cache } from "react";
import { GuideLayout } from "@/components/GuideLayout";
import { COLLECTIONS, type ArticleSummary, type Collection, type PublishedContent } from "@/content/contract";
import { previewFor } from "@/content/preview";
import { PreviewBanner } from "@/components/preview/PreviewBanner";
import { getContentSource } from "@/content/source";
import { serializeJsonLd } from "@/lib/jsonLd";
import { OG_IMAGE, ORGANIZATION_LOGO, SITE, SITE_NAME, pageTitle } from "@/lib/site";

/**
 * Shared by /guides/[slug], /research/[slug] and /research/case-studies/[slug]. A slug published in the
 * other collection is a 404 here, never a duplicate page.
 */
const loadArticle = cache(async (collection: Collection, slug: string): Promise<PublishedContent> => {
  const preview = await previewFor("article", `/${COLLECTIONS[collection]}/${slug}`);
  if (preview && preview.content.collection === collection) return preview.content;
  const article = await getContentSource().getArticle(collection, slug);
  if (!article) notFound();
  return article;
});

/** Build-time slugs for the fixture. Drupal pages render on demand. */
export async function articleStaticParams(collection: Collection) {
  return (await getContentSource().listArticles(collection)).map(({ slug }) => ({ slug }));
}

export async function articleMetadata(collection: Collection, slug: string): Promise<Metadata> {
  const a = await loadArticle(collection, slug);
  const url = `${SITE}${a.path}`;
  const title = pageTitle(a.searchTitle ?? a.title);
  return {
    title: { absolute: title },
    description: a.description,
    alternates: { canonical: url },
    openGraph: {
      type: "article",
      url,
      title,
      description: a.description,
      siteName: SITE_NAME,
      images: [{ url: OG_IMAGE, width: 1200, height: 630 }],
      publishedTime: a.datePublished,
      modifiedTime: a.dateModified,
    },
    twitter: { card: "summary_large_image", title, description: a.description, images: [OG_IMAGE] },
  };
}

function articleSchema(a: PublishedContent) {
  const organization = {
    "@type": "Organization",
    name: SITE_NAME,
    url: SITE,
    logo: { "@type": "ImageObject", url: ORGANIZATION_LOGO },
  };
  const author = a.author
    ? {
        "@type": "Person",
        name: a.author.name,
        ...(a.author.url ? { url: a.author.url } : {}),
        ...(a.author.jobTitle ? { jobTitle: a.author.jobTitle } : {}),
        ...(a.author.sameAs?.length ? { sameAs: a.author.sameAs } : {}),
      }
    : organization;
  const article = {
    "@context": "https://schema.org",
    // Matches the current site: research is a Report, a guide a TechArticle.
    "@type": a.collection === "research" ? "Report" : a.collection === "case-study" ? "Article" : "TechArticle",
    headline: a.title,
    description: a.description,
    datePublished: a.datePublished,
    dateModified: a.dateModified,
    mainEntityOfPage: { "@type": "WebPage", "@id": `${SITE}${a.path}` },
    image: OG_IMAGE,
    author,
    publisher: organization,
    ...(a.sources.length
      ? {
          citation: a.sources.map((s) => ({
            "@type": "CreativeWork",
            name: s.title,
            ...(s.url ? { url: s.url } : {}),
            ...(s.publisher ? { publisher: { "@type": "Organization", name: s.publisher } } : {}),
          })),
        }
      : {}),
  };
  const faq = a.faq.length
    ? {
        "@context": "https://schema.org",
        "@type": "FAQPage",
        mainEntity: a.faq.map((f) => ({ "@type": "Question", name: f.q, acceptedAnswer: { "@type": "Answer", text: f.a } })),
      }
    : null;
  return faq ? [article, faq] : article;
}

/** The current site's article order (frontend/src/data/articles/index.js), most substantial first. */
const READ_ORDER = [
  "chrome-web-store-ratings-do-not-prove-extension-safety",
  "chrome-extension-risk-patterns-2026",
  "can-chrome-extensions-steal-data",
  "browser-extension-supply-chain-attacks",
  "manifest-v3-extension-security",
  "chrome-extension-allowlist-policy",
  "audit-crx-zip-before-release",
];
const rank = (slug: string) => (READ_ORDER.includes(slug) ? READ_ORDER.indexOf(slug) : READ_ORDER.length);

/**
 * Up to three other guides and research articles, picked as the current site
 * picks them (ArticlePage.jsx): same collection and category first, then the
 * same collection, then the other one. Case studies have their own closing links.
 */
async function readNext(a: PublishedContent): Promise<ArticleSummary[]> {
  if (a.collection === "case-study") return [];
  const source = getContentSource();
  const [guides, research] = await Promise.all([source.listArticles("guide"), source.listArticles("research")]);
  const all = [...guides, ...research].filter((x) => x.slug !== a.slug).sort((x, y) => rank(x.slug) - rank(y.slug));
  const own = all.filter((x) => x.path.startsWith(a.collection === "guide" ? "/guides/" : "/research/"));
  return [
    ...own.filter((x) => x.category === a.category),
    ...own.filter((x) => x.category !== a.category),
    ...all.filter((x) => !own.includes(x)),
  ].slice(0, 3);
}

export async function ArticleView({ collection, slug }: { collection: Collection; slug: string }) {
  const a = await loadArticle(collection, slug);
  const next = await readNext(a);
  return (
    <>
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: serializeJsonLd(articleSchema(a)) }} />
      <PreviewBanner path={a.path} />
      <GuideLayout guide={a} readNext={next} />
    </>
  );
}
