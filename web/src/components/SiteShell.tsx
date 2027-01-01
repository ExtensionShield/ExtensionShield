import { repoStars } from "@/lib/github";
import { GITHUB_URL, SITE_NAME } from "@/lib/site";
import { DiscordMark, GitHubMark } from "./BrandIcons";
import { HeaderNav } from "./HeaderNav";
import { pageLabel } from "./siteMenu";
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

/**
 * The pages people look for most, not the whole menu again: four groups of
 * four. Names come from the menu; two pages are only linked here.
 */
const FOOTER = [
  { heading: "Product", pages: ["/scan", "/scan/upload", "/extension-governance"], extra: { label: "Free scanner", href: "/free-extension-scanner" } },
  { heading: "Resources", pages: ["/is-this-chrome-extension-safe", "/chrome-extension-permissions", "/guides", "/research/methodology"] },
  { heading: "Community", pages: ["/contribute", "/community", "/gsoc/ideas", "/challenge"] },
  { heading: "Company", pages: ["/about", "/careers", "/privacy-policy"], extra: { label: "Terms of use", href: "/terms" } },
].map(({ heading, pages, extra }) => ({
  heading,
  links: [...pages.map((href) => ({ label: pageLabel(href), href })), ...(extra ? [extra] : [])],
}));

const DISCORD_URL = "https://discord.gg/mgR4skWB";

/** The footer: one row as wide as the text of the pages, and one line under it. */
export function SiteFooter() {
  return (
    <footer className={styles.footer}>
      <div className={styles.footerInner}>
        <div className={styles.footerBrand}>
          <Brand />
          <p className={styles.footerAbout}>A free Chrome extension manager with built-in security and privacy checks. Manage the extensions you have, and check new ones before you install them.</p>
          <div className={styles.footerSocial}>
            <a className={styles.socialLink} href={GITHUB_URL} aria-label="ExtensionShield on GitHub">
              <GitHubMark />
              GitHub
            </a>
            <a className={styles.socialLink} href={DISCORD_URL} aria-label="ExtensionShield community on Discord">
              <DiscordMark />
              Discord
            </a>
          </div>
        </div>
        <nav aria-label="Footer" className={styles.footerGroups}>
          {FOOTER.map((col) => (
            <div key={col.heading} className={styles.footerGroup}>
              <h2>{col.heading}</h2>
              <ul>
                {col.links.map((l) => (
                  <li key={l.href}><a href={l.href}>{l.label}</a></li>
                ))}
              </ul>
            </div>
          ))}
        </nav>
        <p className={styles.footerNote}>Open source and not affiliated with Google. Verdicts are guidance, not a guarantee.</p>
      </div>
    </footer>
  );
}
