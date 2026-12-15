import { PageView, pageMetadata } from "@/components/pages/PageRoute";
import type { Card, PageContent } from "@/content/contract";
import { SITE, SITE_NAME } from "@/lib/site";

const PATH = "/careers";

export const generateMetadata = () => pageMetadata(PATH);

/** The roles are the cards on the page; the page date is when the list was last reviewed. */
function jobs(page: PageContent) {
  const roles = page.sections.flatMap((s) => s.blocks).flatMap((b): Card[] => (b.type === "cards" ? b.items : []));
  return {
    "@context": "https://schema.org",
    "@type": "ItemList",
    name: `Open roles at ${SITE_NAME}`,
    numberOfItems: roles.length,
    itemListElement: roles.map((role, i) => ({
      "@type": "ListItem",
      position: i + 1,
      item: {
        "@type": "JobPosting",
        title: role.title,
        description: role.text,
        datePosted: page.dateModified,
        employmentType: "FULL_TIME",
        hiringOrganization: { "@type": "Organization", name: SITE_NAME, sameAs: SITE },
        jobLocationType: "TELECOMMUTE",
        applicantLocationRequirements: { "@type": "Country", name: "US" },
      },
    })),
  };
}

export default function CareersPage() {
  return <PageView path={PATH} structuredData={jobs} />;
}
