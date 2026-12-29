import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { connection } from "next/server";
import { cache } from "react";
import { Verdicts } from "@/components/home/Verdicts";
import { EXAMPLES } from "@/components/home/examples";
import { CheckViews } from "@/components/home/CheckViews";
import { HeroActions } from "@/components/home/HeroActions";
import { OpenSource } from "@/components/home/OpenSource";
import { HeroDemo } from "@/components/home/HeroDemo";
import { PageLine } from "@/components/home/PageLine";
import { Reviews } from "@/components/home/Reviews";
import { SectionHead } from "@/components/home/SectionHead";
import x from "@/components/home/Section.module.css";
import type { Faq } from "@/content/contract";
import { previewFor } from "@/content/preview";
import { getContentSource } from "@/content/source";
import { PreviewBanner } from "@/components/preview/PreviewBanner";
import { serializeJsonLd } from "@/lib/jsonLd";
import { OG_IMAGE, SITE, SITE_NAME } from "@/lib/site";
import { getShowcase, SHOWCASE_ID } from "@/scan/server";
import styles from "./HomePreview.module.css";

const loadHomepage = cache(async () => {
  if (process.env.CONTENT_SOURCE === "drupal") await connection();
  const preview = await previewFor("homepage", "/");
  if (preview) return preview.content;
  const home = await getContentSource().getHomepage();
  if (!home) notFound();
  return home;
});

/** An editor's preview of this page is kept out of search by proxy.ts (X-Robots-Tag). */
export async function generateMetadata(): Promise<Metadata> {
  const { searchTitle: title, description } = await loadHomepage();
  return {
    title: { absolute: title },
    description,
    alternates: { canonical: `${SITE}/` },
    openGraph: {
      type: "website", url: `${SITE}/`, title, description, siteName: SITE_NAME,
      images: [{ url: OG_IMAGE, width: 1200, height: 630 }],
    },
    twitter: { card: "summary_large_image", title, description, images: [OG_IMAGE] },
  };
}

export default async function HomePreview() {
  const [home, showcase] = await Promise.all([loadHomepage(), getShowcase(SHOWCASE_ID)]);
  return (
    <>
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: serializeJsonLd(APPLICATION) }} />
      <PreviewBanner path="/" />
      <section className={styles.hero} aria-labelledby="home-title">
        <div className={styles.heroText}>
          <h1 id="home-title" className="visually-hidden">{home.headline}</h1>
          <HeroActions />
        </div>
        <HeroDemo scans={EXAMPLES} note={home.heroNote} />
        <p className={styles.heroBeta}>
          <span className={styles.heroBetaTag}>Beta</span>
          <span>{home.beta} <a href={home.betaLink.href}>{home.betaLink.label}</a></span>
        </p>
      </section>

      <PageLine>
        <CheckViews intro={home.manager} source={home.managerSource} examples={EXAMPLES} note={home.heroNote} />
        <Verdicts intro={home.verdicts} examples={EXAMPLES} note={home.heroNote} />
        <OpenSource intro={home.openSource} steps={home.steps} showcase={showcase} />
        <Reviews intro={home.reviewsIntro} rating={home.rating} ratings={home.ratings} reviews={home.reviews} />

        <section id="faq" className={styles.questions} aria-labelledby="faq-heading">
          {home.faq.length > 0 && (
            <>
              <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: serializeJsonLd(faqSchema(home.faq)) }} />
              <header className={styles.questionsHead}>
                <SectionHead id="faq-heading" intro={home.questions} />
              </header>
              <div className={styles.faqList}>
                {home.faq.map((f) => (
                  <details key={f.q}>
                    <summary>
                      <span className={styles.faqQ}>{f.q}</span>
                      <span className={styles.faqIcon} aria-hidden="true" />
                    </summary>
                    <p>{f.a}</p>
                  </details>
                ))}
              </div>
            </>
          )}
          <nav className={styles.learn} aria-labelledby="featured-heading">
            <h2 id="featured-heading" className={x.kicker} data-stop="on">{home.featuredHeading}</h2>
            <ul>
              {home.featured.map((link, i) => (
                <li key={`${link.href}-${i}`}>
                  <a href={link.href}>
                    <span>{link.label}</span>
                    <span className={styles.learnArrow} aria-hidden="true">→</span>
                  </a>
                </li>
              ))}
            </ul>
          </nav>
        </section>
      </PageLine>
    </>
  );
}

/** As on the former Vite homepage (frontend/src/pages/HomePage.jsx, softwareAppSchema; since removed). */
const APPLICATION = {
  "@context": "https://schema.org",
  "@type": "SoftwareApplication",
  name: SITE_NAME,
  applicationCategory: "SecurityApplication",
  operatingSystem: "Web",
  offers: [{ "@type": "Offer", price: "0", priceCurrency: "USD", description: "Free public extension scan by Chrome Web Store URL" }],
  description:
    "Open-source scanner for browser extension security, privacy, and governance. Scan Chrome Web Store extensions and generate evidence-backed Security, Privacy, and Governance reports.",
  url: `${SITE}/scan`,
};

function faqSchema(faq: Faq[]) {
  return {
    "@context": "https://schema.org",
    "@type": "FAQPage",
    mainEntity: faq.map((f) => ({ "@type": "Question", name: f.q, acceptedAnswer: { "@type": "Answer", text: f.a } })),
  };
}
