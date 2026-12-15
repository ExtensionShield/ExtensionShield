import { PageView, pageMetadata } from "@/components/pages/PageRoute";
import type { PageContent } from "@/content/contract";
import { SITE } from "@/lib/site";

const PATH = "/free-extension-scanner";

export const generateMetadata = () => pageMetadata(PATH);

/** As on the former Vite page (frontend/src/pages/landing/seoLongFormContent.js; since removed). */
const application = (page: PageContent) => ({
  "@context": "https://schema.org",
  "@type": "SoftwareApplication",
  name: "ExtensionShield Free Chrome Extension Scanner",
  applicationCategory: "SecurityApplication",
  operatingSystem: "Web",
  offers: { "@type": "Offer", price: "0", priceCurrency: "USD" },
  description:
    "Free scanner for Chrome Web Store extensions. Review permissions, privacy risks, and code findings, and get a verdict (Allow, Needs review, or Block) before you install.",
  url: `${SITE}${page.path}`,
});

export default function FreeExtensionScannerPage() {
  return <PageView path={PATH} structuredData={application} />;
}
