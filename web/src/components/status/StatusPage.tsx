import styles from "./StatusPage.module.css";

/** Error pages inside the site shell. The 410 page for the edge is edge/router.ts GONE_HTML. */
export function StatusPage({ code, title, text }: { code: number; title: string; text: string }) {
  return (
    <section className={styles.page} aria-labelledby="status-title">
      <p className={styles.code}>Error {code}</p>
      <h1 id="status-title">{title}</h1>
      <p className={styles.text}>{text}</p>
      <nav className={styles.links} aria-label="Where to go next">
        {/* The current site's 404 links (NotFoundPage.jsx); "How scoring works" now reads in verdict terms. */}
        <a className="button" href="/scan">Scan an extension</a>
        <a href="/">Home</a>
        <a href="/research/methodology">How verdicts are decided</a>
      </nav>
    </section>
  );
}
