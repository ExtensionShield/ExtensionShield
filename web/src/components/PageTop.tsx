import type { ReactNode } from "react";
import section from "./home/Section.module.css";
import styles from "./PageTop.module.css";

const RESEARCH = [
  ["Findings", "/research"],
  ["Case Studies", "/research/case-studies"],
  ["How We Decide", "/research/methodology"],
  ["Guides", "/guides"],
] as const;

export const isResearchTab = (path: string) => RESEARCH.some(([, href]) => href === path);

/**
 * The green top of a page to read, in the same column as the text under it.
 * `tab`: the page's own address, when it is one of the four
 * Research pages, which show links to each other.
 */
export function PageTop({
  crumbs = [],
  kicker,
  title,
  image,
  article = false,
  tab,
  children,
}: {
  crumbs?: { label: string; href: string }[];
  kicker?: ReactNode;
  title: string;
  image?: ReactNode;
  /** A long title, set a little smaller. */
  article?: boolean;
  tab?: string;
  children?: ReactNode;
}) {
  return (
    <header className={styles.band} data-article={article || undefined}>
      <div className={styles.inner}>
        {crumbs.length > 0 && (
          <nav className={styles.crumbs} aria-label="Breadcrumb">
            <ol>
              {crumbs.map((c) => (
                <li key={c.href}>
                  <a href={c.href}>{c.label}</a>
                </li>
              ))}
            </ol>
          </nav>
        )}
        <div className={image ? styles.withImage : undefined}>
          {image}
          <div>
            {kicker && <p className={section.kicker}>{kicker}</p>}
            <h1>{title}</h1>
            {children}
          </div>
        </div>
        {tab && (
          <nav className={styles.tabs} aria-label="Research pages">
            {RESEARCH.map(([label, href]) => (
              <a key={href} href={href} aria-current={href === tab ? "page" : undefined}>
                {label}
              </a>
            ))}
          </nav>
        )}
      </div>
    </header>
  );
}

/** The page's sections, folded away until someone wants them. */
export function OnThisPage({ sections }: { sections: { id: string; heading: string }[] }) {
  return (
    <nav className={styles.toc} aria-label="On this page">
      <details>
        <summary>
          On this page
          <svg viewBox="0 0 12 12" aria-hidden="true"><path d="m3 4.5 3 3 3-3" /></svg>
        </summary>
        <ol>
          {sections.map((s) => (
            <li key={s.id}>
              <a href={`#${s.id}`}>{s.heading}</a>
            </li>
          ))}
        </ol>
      </details>
    </nav>
  );
}
