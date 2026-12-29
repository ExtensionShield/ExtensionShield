import { collectionIndexPath, type ArticleSummary, type PublishedContent } from "@/content/contract";
import { ArticleBlocks } from "./ArticleBlocks";
import styles from "./GuideLayout.module.css";

const formatDate = (iso: string) =>
  new Date(`${iso}T00:00:00Z`).toLocaleDateString("en-US", { year: "numeric", month: "long", day: "numeric", timeZone: "UTC" });

const INDEX_LABEL = { guide: "Guides", research: "Research", "case-study": "Case studies" } as const;

/** Keep links to retired sections pointing to the current data on the same page. */
const LEGACY_SECTION_ANCHORS: Record<string, Record<string, string>> = {
  "chrome-extension-risk-patterns-2026": { "permission-prevalence": "rating-vs-score" },
  "chrome-web-store-ratings-do-not-prove-extension-safety": { "permission-prevalence": "the-4-5-star-band" },
};

export function GuideLayout({ guide: g, readNext = [] }: { guide: PublishedContent; readNext?: ArticleSummary[] }) {
  // As on the current site: research leads with "Key findings", guides with "In short".
  const summaryLabel = g.collection === "research" ? "Key findings" : "In short";
  const toc = g.sections.length >= 4 ? g.sections : [];
  const indexLabel = INDEX_LABEL[g.collection];
  const anchorAliases = LEGACY_SECTION_ANCHORS[g.slug];

  return (
    <article className={styles.article}>
      <nav className={styles.crumbs} aria-label="Breadcrumb">
        {g.collection === "case-study" && (
          <>
            <a href="/research">Research</a>
            <span aria-hidden="true">/</span>
          </>
        )}
        <a href={collectionIndexPath(g.collection)}>{indexLabel}</a>
        {g.category !== indexLabel && (
          <>
            <span aria-hidden="true">/</span>
            <span>{g.category}</span>
          </>
        )}
      </nav>

      <header className={styles.masthead}>
        <p className={styles.meta}>
          <time dateTime={g.datePublished}>{formatDate(g.datePublished)}</time>
          {g.readingTimeMinutes ? <> · {g.readingTimeMinutes} min read</> : null}
        </p>
        <h1>{g.title}</h1>
        <p className={styles.standfirst}>{g.description}</p>
        {g.author && (
          <p className={styles.byline}>
            By{" "}
            {g.author.url ? <a href={g.author.url} rel="author">{g.author.name}</a> : g.author.name}
            {g.author.jobTitle && <span>, {g.author.jobTitle}</span>}
          </p>
        )}
        {g.dateModified !== g.datePublished && (
          <p className={styles.updated}>
            Last updated <time dateTime={g.dateModified}>{formatDate(g.dateModified)}</time>
          </p>
        )}
      </header>

      <div className={styles.bodyGrid}>
        {toc.length > 0 && (
          <nav className={styles.toc} aria-label="On this page">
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
        <div className={styles.body}>
          {g.keyFindings.length > 0 && (
            <aside className={styles.keyFindings} aria-label={summaryLabel}>
              <h2>{summaryLabel}</h2>
              <ul>
                {g.keyFindings.map((k, i) => (
                  <li key={i}>{k}</li>
                ))}
              </ul>
            </aside>
          )}

          <div className={styles.prose}>
            {g.sections.map((s) => (
              <section key={s.id} id={s.id}>
                {anchorAliases?.[s.id] && <span id={anchorAliases[s.id]} aria-hidden="true" />}
                <h2>{s.heading}</h2>
                <ArticleBlocks blocks={s.blocks} />
              </section>
            ))}
          </div>

          {g.faq.length > 0 && (
            <section className={styles.faq} aria-labelledby="faq-title">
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
            <section className={styles.sources} aria-labelledby="sources-title">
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
                    {/* As on the current site: case studies read "publisher · date", articles "— publisher (date)". */}
                    {g.collection === "case-study" ? (
                      (s.publisher || s.date) && <span className="muted"> · {[s.publisher, s.date].filter(Boolean).join(" · ")}</span>
                    ) : (
                      <>
                        {s.publisher && <span className="muted"> — {s.publisher}</span>}
                        {s.date && <span className="muted"> ({s.date})</span>}
                      </>
                    )}
                  </li>
                ))}
              </ol>
            </section>
          )}

          <p className={styles.cta}>
            <a className="button" href="/scan">
              Scan an extension with ExtensionShield
            </a>
          </p>

          {readNext.length > 0 && (
            <section className={styles.related} aria-labelledby="read-next-title">
              <h2 id="read-next-title">Read next</h2>
              <ul>
                {readNext.map((r) => (
                  <li key={r.path}>
                    <a href={r.path}>
                      {r.title} <span aria-hidden="true">→</span>
                    </a>
                  </li>
                ))}
              </ul>
            </section>
          )}

          {g.internalLinks.length > 0 && (
            <section className={styles.related} aria-labelledby="related-title">
              <h2 id="related-title">Related pages</h2>
              <ul>
                {g.internalLinks.map((l) => (
                  <li key={l.href}>
                    <a href={l.href}>
                      {l.label} <span aria-hidden="true">→</span>
                    </a>
                  </li>
                ))}
              </ul>
            </section>
          )}
        </div>
      </div>
    </article>
  );
}
