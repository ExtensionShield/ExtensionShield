import { ArticleIndex, indexMetadata, type IndexCopy } from "@/components/articles/ArticleIndex";

// The former Vite /research page (frontend/src/pages/research/ResearchPage.jsx, since removed).
const copy: IndexCopy = {
  title: "Extension Threat Research & Case Studies",
  description:
    "In-depth security research on Chrome extension threats, malware analysis, and case studies of deceptive extensions like Honey.",
  eyebrow: "Research Hub",
  heading: "Extension Security Research",
  intro: "In-depth analysis, case studies, and the method behind ExtensionShield's verdicts.",
};

export const metadata = indexMetadata("research", copy);

export default function ResearchIndexPage() {
  return <ArticleIndex collection="research" copy={copy} firstFinding />;
}
