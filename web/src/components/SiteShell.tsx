import { repoStars } from "@/lib/github";
import { GITHUB_URL, SITE_NAME } from "@/lib/site";
import { DiscordMark, GitHubOutline, StarOutline } from "./BrandIcons";
import { HeaderNav } from "./HeaderNav";
import styles from "./SiteShell.module.css";

function Brand() {
  return (
    <a className={styles.brand} href="/">
      {/* eslint-disable-next-line @next/next/no-img-element */}
      <img src="/_web/extension-shield-logo.svg" alt="" width={32} height={32} />
      {SITE_NAME}
    </a>
  );
}

/** Server component: the star count is fetched here and cached, never by the browser. */
export async function SiteHeader() {
  const stars = await repoStars();
  return (
    <header className={styles.headerBand}>
      <div className={styles.header}>
        <Brand />
        <HeaderNav stars={stars} />
      </div>
    </header>
  );
}

// The current site's footer destinations (frontend/src/nav/navigation.js,
// footerConfig), without the retired Risk Score page.
const FOOTER = [
  {
    heading: "Product",
    links: [
      ["Scan an extension", "/scan"],
      ["Inspect a CRX or ZIP", "/scan/upload"],
      ["Is this extension safe?", "/is-this-chrome-extension-safe"],
      ["Permissions explained", "/chrome-extension-permissions"],
      ["Extension Governance", "/extension-governance"],
    ],
  },
  {
    heading: "Research",
    links: [["Findings", "/research"], ["Case Studies", "/research/case-studies"], ["How We Decide", "/research/methodology"], ["Guides", "/guides"]],
  },
  {
    heading: "Company",
    links: [
      ["About", "/about"],
      ["Open Source", "/open-source"],
      ["Challenge", "/challenge"],
      ["Community", "/community"],
      ["Careers", "/careers"],
      ["Privacy Policy", "/privacy-policy"],
    ],
  },
] as const;

const DISCORD_URL = "https://discord.gg/mgR4skWB";

/** The footer as on the current site, without its copyright line. Server component, like the header. */
export async function SiteFooter() {
  const stars = await repoStars();
  return (
    <footer className={styles.footer}>
      <div className={styles.footerInner}>
        <div className={styles.footerGrid}>
          <div className={styles.footerBrandCol}>
            <a className={styles.footerBrand} href="/">
              {/* eslint-disable-next-line @next/next/no-img-element */}
              <img className={styles.footerLogo} src="/_web/extension-shield-logo.svg" alt="" width={40} height={40} />
              <span className={styles.footerName}>{SITE_NAME}</span>
            </a>
            <p className={styles.footerTagline}>Pre-install extension security you can trust.</p>
            <p className={styles.footerAbout}>
              Open-source scanner for browser extension security, privacy, and governance. Pre-install reports with
              evidence-linked findings so you can review extensions before install.
            </p>
            <div className={styles.footerSocial}>
              <a
                className={styles.socialLink}
                href={GITHUB_URL}
                aria-label={stars === null ? "ExtensionShield on GitHub" : `ExtensionShield on GitHub, ${stars} stars`}
              >
                <GitHubOutline />
                <span>GitHub</span>
                {stars !== null && (
                  <span className={styles.socialStars}>
                    <StarOutline />
                    {stars}
                  </span>
                )}
              </a>
              <a className={styles.socialLink} href={DISCORD_URL} aria-label="ExtensionShield community on Discord">
                <DiscordMark />
                <span>Discord</span>
              </a>
            </div>
          </div>
          <nav aria-label="Footer" className={styles.footerLinks}>
            <div className={styles.footerGroups}>
              {FOOTER.map((col) => (
                <div key={col.heading} className={styles.footerGroup}>
                  <h2>{col.heading}</h2>
                  <ul>
                    {col.links.map(([label, href]) => (
                      <li key={href}><a href={href}>{label}</a></li>
                    ))}
                  </ul>
                </div>
              ))}
            </div>
          </nav>
        </div>
        <div className={styles.footerBottom}>
          <span className={styles.footerAccent} aria-hidden="true" />
          <p>
            ExtensionShield is an independent tool and is not affiliated with Google, the Chrome Web Store, or any browser
            manufacturer.
          </p>
        </div>
      </div>
    </footer>
  );
}
