import type { Metadata } from "next";
import { EvidenceToVerdict } from "@/components/EvidenceToVerdict";

/*
 * Homepage PREVIEW. Not routed in production: "/" stays on the Vite site
 * until the scan-form handoff is tested and stanzin approves the cutover.
 * noindex so a preview deployment can never compete with the live homepage.
 *
 * Headline and subhead reuse copy already published on the live homepage
 * (frontend/src/pages/HomePage.jsx at 62283b4).
 */
export const metadata: Metadata = {
  title: { absolute: "Homepage preview | ExtensionShield" },
  robots: { index: false, follow: false },
};

export default function HomePreview() {
  return (
    <div className="home">
      <section className="hero container">
        <p className="eyebrow">Free · Open-source · Chrome extension scanner</p>
        <h1>
          Extensions can access your browsing data. <span className="accent">Scan one before you install it.</span>
        </h1>
        <p className="lede">
          ExtensionShield checks permissions, privacy exposure, code signals, and publisher transparency before an
          extension reaches your browser.
        </p>
        <p className="hero-actions">
          <a className="button" href="/scan">
            Scan an extension
          </a>
          <a className="button button-quiet" href="/research/methodology">
            How verdicts are decided
          </a>
        </p>
      </section>

      <section className="container" aria-label="From evidence to verdict">
        <EvidenceToVerdict />
      </section>

      <section className="container home-split">
        <div>
          <p className="eyebrow">The update gap</p>
          <h2>The extension you trusted can change after install.</h2>
          <p>
            Extensions auto-update. A later version can change code behavior, network destinations, or privacy
            practices, even when its declared permissions stay the same.
          </p>
          <p>Re-scan periodically to see what changed.</p>
        </div>
        <div>
          <h2>Guides and research</h2>
          <ul className="link-list">
            <li>
              <a href="/guides/audit-crx-zip-before-release">How to audit a CRX or ZIP Chrome extension before release</a>
            </li>
            <li>
              <a href="/research/case-studies/honey">Honey case study</a>
            </li>
            <li>
              <a href="/guides">All guides</a>
            </li>
          </ul>
        </div>
      </section>
    </div>
  );
}
