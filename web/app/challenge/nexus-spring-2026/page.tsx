import { PageView, pageMetadata } from "@/components/pages/PageRoute";
import type { PageContent } from "@/content/contract";
import { SITE, SITE_NAME } from "@/lib/site";

const PATH = "/challenge/nexus-spring-2026";

export const generateMetadata = () => pageMetadata(PATH);

/** A finished online event, as the current site describes it. */
function event(page: PageContent) {
  return {
    "@context": "https://schema.org",
    "@type": "Event",
    name: `${SITE_NAME} Threat Report Challenge`,
    description: page.description,
    url: `${SITE}${page.path}`,
    eventAttendanceMode: "https://schema.org/OnlineEventAttendanceMode",
    eventStatus: "https://schema.org/EventCompleted",
    organizer: [
      { "@type": "Organization", name: "Nexus Spring of Code" },
      { "@type": "Organization", name: SITE_NAME, url: SITE },
    ],
  };
}

export default function NexusSpring2026Page() {
  return <PageView path={PATH} structuredData={event} />;
}
