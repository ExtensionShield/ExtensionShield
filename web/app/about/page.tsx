import { PageView, pageMetadata } from "@/components/pages/PageRoute";

const PATH = "/about";

export const generateMetadata = () => pageMetadata(PATH);

/** As on the former Vite page (frontend/src/pages/AboutUsPage.jsx, FOUNDER_SCHEMA; since removed). */
const founder = () => ({
  "@context": "https://schema.org",
  "@type": "Person",
  name: "Stanzin Norzang",
  jobTitle: "Founder & Engineer",
  sameAs: ["https://github.com/Stanzin7", "https://www.linkedin.com/in/stanzin-norzang7/"],
});

export default function AboutPage() {
  return <PageView path={PATH} structuredData={founder} handle="StrawHatStanzin" />;
}
