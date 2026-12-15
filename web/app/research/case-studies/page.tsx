import { ArticleIndex, indexMetadata, type CardCopy, type IndexCopy } from "@/components/articles/ArticleIndex";
import { getContentSource } from "@/content/source";
import { serializeJsonLd } from "@/lib/jsonLd";
import { SITE } from "@/lib/site";

// The former Vite /research/case-studies page (CaseStudiesPage.jsx and data/caseStudiesData.js, since removed).
const copy: IndexCopy = {
  title: "Chrome Extension Case Studies | Sourced Extension Research",
  description:
    "Sourced write-ups of documented extension conduct: the contested reporting on PayPal's Honey affiliate practices, and the ad blocker clones found injecting ads. Editorial summaries, not scan results.",
  heading: "Chrome Extension Security Case Studies",
  intro:
    "Sourced write-ups of extension conduct documented by third parties. Two studies: the contested December 2024 reporting on PayPal's Honey affiliate practices, and the ad-blocker clones AdGuard and Imperva found injecting ads. Each states what its sources establish and what remains disputed. These are editorial summaries, not ExtensionShield scan results.",
};

const CARDS: CardCopy = {
  honey: {
    label: "Affiliate Practices",
    title: "Honey Extension Case Study",
    subtitle: "17M monthly users at acquisition. $4B deal.",
    text: "What the December 2024 reporting on PayPal's Honey extension established, what the affiliate industry disputes, and why a high star rating said nothing about any of it.",
  },
  "fake-ad-blockers": {
    label: "Ad Injection",
    title: "Fake Ad Blockers",
    subtitle: "Wolves in Sheep's Clothing",
    text: "How ad blocker clones were found injecting ads instead of blocking them: the jQuery-hidden payload, signature matching against a remote list, and anti-debugging. 20M+ installs across five extensions.",
  },
};

export const metadata = indexMetadata("case-study", copy);

export default async function CaseStudiesIndexPage() {
  const studies = await getContentSource().listArticles("case-study");
  const itemList = {
    "@context": "https://schema.org",
    "@type": "ItemList",
    name: "Chrome Extension Security Case Studies",
    description:
      "Sourced write-ups of extension conduct documented by third parties, stating what each source establishes and what remains disputed.",
    numberOfItems: studies.length,
    itemListElement: studies.map((s, i) => ({ "@type": "ListItem", position: i + 1, url: `${SITE}${s.path}`, name: CARDS[s.slug]?.title ?? s.title })),
  };
  return (
    <>
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: serializeJsonLd(itemList) }} />
      <ArticleIndex collection="case-study" copy={copy} crumbs={[{ label: "Research", href: "/research" }]} cards={CARDS} />
    </>
  );
}
