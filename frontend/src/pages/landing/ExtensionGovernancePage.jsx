import React from "react";
import { Link, useNavigate } from "react-router-dom";
import SEOHead from "../../components/SEOHead";
import "../compare/ComparePage.scss";

const governanceSchema = {
  "@context": "https://schema.org",
  "@type": "SoftwareApplication",
  "name": "ExtensionShield",
  "applicationCategory": "SecurityApplication",
  "operatingSystem": "Web",
  "description": "Open-source browser extension scanner with Security, Privacy, and Governance checks and an evidence-backed verdict for pre-install review.",
  "url": "https://extensionshield.com/extension-governance"
};

const ExtensionGovernancePage = () => {
  const navigate = useNavigate();

  return (
    <>
      <SEOHead
        title="Extension Governance Platform | Browser Extension Compliance"
        description="Browser extension scanner with governance checks for pre-install review, and a verdict with evidence attached to each finding."
        pathname="/extension-governance"
        ogType="website"
        keywords="extension governance platform, browser extension compliance, extension governance, browser extension governance, extension policy"
        schema={governanceSchema}
      />
      <div className="compare-page">
        <div className="compare-container">
          <div className="compare-back-wrapper">
            <button type="button" className="compare-back" onClick={() => navigate(-1)}>
              Back
            </button>
          </div>

          <header className="compare-header">
            <h1>Extension Governance Platform</h1>
            <p>
              ExtensionShield helps teams assess browser extensions before they reach production browsers: each scan produces a verdict (Allow, Needs review, or Block) from Security, Privacy, and Governance findings, with evidence attached to every finding to support a security review.
            </p>
          </header>

          <div className="compare-prose">
            <h2>From scanner output to governance decisions</h2>
            <p>
              Security teams do not need another raw finding list. They need findings they can act on: each ExtensionShield scan produces a verdict from Security, Privacy, and Governance findings, and each finding includes evidence you can use to support a security review.
            </p>

            <h2>How ExtensionShield helps today</h2>
            <ul>
              <li><strong>Pre-install review:</strong> scan Chrome Web Store extensions before users install them.</li>
              <li><strong>Verdict and report:</strong> see the verdict and the Security, Privacy, and Governance findings behind it to inform your own organizational policy.</li>
              <li><strong>Local build review:</strong> inspect CRX or ZIP files in your browser or scan them with the CLI.</li>
              <li><strong>Re-review by re-scanning:</strong> re-scan an extension and review its current findings.</li>
              <li><strong>Evidence per finding:</strong> each finding includes evidence you can use to support a security review.</li>
            </ul>

            <h2>Browser extension compliance</h2>
            <p>
              Browser extension compliance is not just whether an extension exists in inventory. It is whether the extension's access, disclosures, and claimed-vs-actual behavior match your acceptable risk policy. ExtensionShield checks Terms-of-Service alignment, disclosure and privacy-policy consistency, and claimed-vs-actual behavior, and each finding includes evidence you can use to support a security review.
            </p>
          </div>

          <div className="compare-cta">
            <Link to="/scan">Review an extension</Link>
          </div>

          <div className="compare-links">
            <h3>Related</h3>
            <ul>
              <li><Link to="/research/methodology">How verdicts are decided</Link></li>
              <li><Link to="/scan/upload">Inspect a CRX or ZIP</Link></li>
              <li><Link to="/guides/chrome-extension-allowlist-policy">Chrome extension allowlist policy</Link></li>
            </ul>
          </div>
        </div>
      </div>
    </>
  );
};

export default ExtensionGovernancePage;
