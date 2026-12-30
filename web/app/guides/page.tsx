import { ArticleIndex, indexMetadata, type IndexCopy } from "@/components/articles/ArticleIndex";

const copy: IndexCopy = {
  title: "Chrome Extension Security Guides | Permissions, Manifest V3 & Governance",
  description:
    "Practical reference guides on browser extension security: dangerous permissions, Manifest V3, supply chain attacks, allowlist policy, and pre-release CRX audits.",
  eyebrow: "Guides",
  heading: "Extension security guides",
  intro:
    "What permissions really grant, how attacks reach installed extensions, and how to check a build before release. Every claim is sourced.",
};

export const metadata = indexMetadata("guide", copy);

export default function GuidesIndexPage() {
  return <ArticleIndex collection="guide" copy={copy} />;
}
