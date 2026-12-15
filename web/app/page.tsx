import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { connection } from "next/server";
import { cache } from "react";
import { EXAMPLES, HERO_EXAMPLE } from "@/components/home/examples";
import { AccessDemo } from "@/components/home/AccessDemo";
import { ExtensionBand } from "@/components/home/ExtensionBand";
import { HeroDemo } from "@/components/home/HeroDemo";
import { OpenByDesign } from "@/components/home/OpenByDesign";
import { RotatingWord } from "@/components/home/RotatingWord";
import { ScanPipeline } from "@/components/home/ScanPipeline";
import x from "@/components/home/Section.module.css";
import type { Faq } from "@/content/contract";
import { previewFor } from "@/content/preview";
import { getContentSource } from "@/content/source";
import { PreviewBanner } from "@/components/preview/PreviewBanner";
import { serializeJsonLd } from "@/lib/jsonLd";
import { OG_IMAGE, SITE, SITE_NAME } from "@/lib/site";
import styles from "./HomePreview.module.css";

const loadHomepage = cache(async () => {
  if (process.env.CONTENT_SOURCE === "drupal") await connection();
  const preview = await previewFor("homepage", "/");
  if (preview) return preview.content;
  const home = await getContentSource().getHomepage();
  if (!home) notFound();
  return home;
});

/**
 * The public homepage's search title and description: the current site's
 * (frontend/index.html), without the retired risk-score wording. An editor's
 * preview of this page is kept out of search by proxy.ts (X-Robots-Tag).
 */
export const HOME_TITLE = "Free Chrome Extension Scanner | ExtensionShield";
export const HOME_DESCRIPTION =
  "Free, open-source Chrome extension scanner. Paste a Web Store URL to check permissions, site access, code and publisher disclosures, and get a verdict of Allow, Needs review or Block with evidence for every finding.";

export const metadata: Metadata = {
  title: { absolute: HOME_TITLE },
  description: HOME_DESCRIPTION,
  alternates: { canonical: `${SITE}/` },
  openGraph: {
    type: "website", url: `${SITE}/`, title: HOME_TITLE, description: HOME_DESCRIPTION, siteName: SITE_NAME,
    images: [{ url: OG_IMAGE, width: 1200, height: 630 }],
  },
  twitter: { card: "summary_large_image", title: HOME_TITLE, description: HOME_DESCRIPTION, images: [OG_IMAGE] },
};

/** What an extension's permissions can let it do, one word at a time in the headline. */
const HERO_WORDS = ["read.", "change.", "track."];

export default async function HomePreview() {
  const home = await loadHomepage();
  return (
    <>
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: serializeJsonLd(APPLICATION) }} />
      <PreviewBanner path="/" />
      <section className={styles.hero} aria-labelledby="home-title">
        <div className={styles.heroText}>
          <h1 id="home-title" className={styles.heroTitle}>
            <span className={styles.heroLine}>See what a Chrome</span>{" "}
            <span className={styles.heroLine}>
              extension can <RotatingWord words={HERO_WORDS} label="read, change or track." className={styles.heroWord} />
            </span>
          </h1>
        </div>
        <HeroDemo scan={HERO_EXAMPLE.scan} developer={HERO_EXAMPLE.developer} warning={HERO_EXAMPLE.warning} note={home.heroNote} />
      </section>

      <AccessDemo scan={HERO_EXAMPLE.scan} warning={HERO_EXAMPLE.warning} />
      <ScanPipeline examples={EXAMPLES} />

      <OpenByDesign />
      <ExtensionBand />

      <section id="faq" className={styles.questions} aria-labelledby="faq-heading">
        {home.faq.length > 0 && (
          <>
            <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: serializeJsonLd(faqSchema(home.faq)) }} />
            <header className={styles.questionsHead}>
              <p className={x.kicker}>Questions</p>
              <h2 id="faq-heading" className={x.title}>Frequently asked questions</h2>
            </header>
            <div className={styles.faqList}>
              {home.faq.map((f, i) => (
                <details key={f.q}>
                  <summary>
                    <span className={styles.faqNum} aria-hidden="true">{String(i + 1).padStart(2, "0")}</span>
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
          <h2 id="featured-heading" className={x.kicker}>{home.featuredHeading}</h2>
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
