import { PageView, pageMetadata } from "@/components/pages/PageRoute";
import type { PageContent } from "@/content/contract";
import { SITE } from "@/lib/site";

const PATH = "/extension-governance";

export const generateMetadata = () => pageMetadata(PATH);

/** As on the former Vite page (frontend/src/pages/landing/ExtensionGovernancePage.jsx; since removed). */
const application = (page: PageContent) => ({
  "@context": "https://schema.org",
  "@type": "SoftwareApplication",
  name: "ExtensionShield",
  applicationCategory: "SecurityApplication",
  operatingSystem: "Web",
  description:
    "Open-source browser extension scanner with Security, Privacy, and Governance checks and an evidence-backed verdict for pre-install review.",
  url: `${SITE}${page.path}`,
});

export default function ExtensionGovernancePage() {
  return <PageView path={PATH} structuredData={application} />;
}
