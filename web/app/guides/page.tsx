import { ArticleIndex, indexMetadata, type IndexCopy } from "@/components/articles/ArticleIndex";
import styles from "@/components/articles/ArticleIndex.module.css";
import { getContentSource } from "@/content/source";

// Matches the current /guides page.
const copy: IndexCopy = {
  title: "Chrome Extension Security Guides | Permissions, Manifest V3 & Governance",
  description:
    "Practical reference guides on browser extension security: dangerous permissions, Manifest V3, supply chain attacks, allowlist policy, and pre-release CRX audits.",
  heading: "Extension security guides",
  intro:
    "Reference material for reviewing browser extensions: what permissions actually grant, how supply chain attacks reach installed users, what Manifest V3 did and did not fix, and how to run a pre-release audit. Every claim is sourced.",
};

export const metadata = indexMetadata("guide", copy);

export default async function GuidesIndexPage() {
  const research = await getContentSource().listArticles("research");
  return (
    <ArticleIndex collection="guide" copy={copy}>
      {/* As on the current page: original research is pointed to, not listed as a peer. */}
      <section className={styles.more} aria-labelledby="original-research">
        <h2 id="original-research">Original research</h2>
        <p>These are built on ExtensionShield&apos;s own scan corpus rather than compiled from public documentation.</p>
        <ul>
          {research.map((a) => (
            <li key={a.slug}>
              <a href={a.path}>{a.title}</a>
            </li>
          ))}
          <li>
            <a href="/research/case-studies">Extension security case studies</a>
          </li>
        </ul>
      </section>
    </ArticleIndex>
  );
}
