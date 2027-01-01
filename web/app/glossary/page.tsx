import { PageView, pageMetadata } from "@/components/pages/PageRoute";
import type { PageContent } from "@/content/contract";
import { SITE } from "@/lib/site";

const PATH = "/glossary";

export const generateMetadata = () => pageMetadata(PATH);

/** Each term is a section: its heading names the term and its first paragraph defines it. */
function terms(page: PageContent) {
  const url = `${SITE}${page.path}`;
  return {
    "@context": "https://schema.org",
    "@type": "DefinedTermSet",
    "@id": url,
    name: page.title,
    url,
    hasDefinedTerm: page.sections.flatMap((s) => {
      const definition = s.blocks.find((b) => b.type === "p");
      return definition?.type === "p"
        ? [{ "@type": "DefinedTerm", name: s.heading, description: definition.text, url: `${url}#${s.id}`, inDefinedTermSet: url }]
        : [];
    }),
  };
}

/** Preserve bookmarked glossary terms after renaming their anchors. */
const OLD_ANCHORS = {
  "mv3-manifest-v3": "mv3-(manifest-v3)",
  "sast-static-application-security-testing": "sast-(static-application-security-testing)",
  verdict: "risk-score",
};

export default function GlossaryPage() {
  return <PageView path={PATH} structuredData={terms} terms anchorAliases={OLD_ANCHORS} />;
}
