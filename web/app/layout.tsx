import type { Metadata, Viewport } from "next";
import localFont from "next/font/local";
import { authConfigured } from "@/auth/config";
import { isLive } from "../edge/routes.config";
import { Analytics } from "@/components/Analytics";
import { SessionHandover } from "@/components/auth/SessionHandover";
import { SiteFooter, SiteHeader } from "@/components/SiteShell";
import { serializeJsonLd } from "@/lib/jsonLd";
import { OG_IMAGE, SITE, SITE_NAME } from "@/lib/site";
import "./globals.css";

const dmSans = localFont({
  src: "./fonts/dm-sans-latin-standard-normal.woff2",
  weight: "100 1000",
  style: "normal",
  variable: "--font-dm-sans",
  display: "swap",
  preload: false,
});

const jetBrainsMono = localFont({
  src: "./fonts/jetbrains-mono-latin-wght-normal.woff2",
  weight: "100 800",
  style: "normal",
  variable: "--font-jetbrains-mono",
  display: "swap",
  preload: false,
  adjustFontFallback: false,
});

export const metadata: Metadata = {
  metadataBase: new URL(SITE),
  applicationName: SITE_NAME,
  // The current site's icons (frontend/index.html), at their true pixel sizes.
  icons: {
    icon: [
      { url: "/_web/favicon-512x512.png", sizes: "512x512", type: "image/png" },
      { url: "/_web/favicon-128x128.png", sizes: "128x128", type: "image/png" },
      { url: "/_web/favicon-48x48.png", sizes: "48x48", type: "image/png" },
      { url: "/_web/favicon-16x16.png", sizes: "16x16", type: "image/png" },
    ],
    shortcut: "/_web/favicon-48x48.png",
    apple: { url: "/_web/apple-touch-icon.png", sizes: "256x256", type: "image/png" },
  },
  manifest: "/_web/manifest.webmanifest",
};

export const viewport: Viewport = {
  themeColor: "#ffffff",
  colorScheme: "light",
};

/** Site-wide Organization and WebSite data, as in the current site's HTML shell (frontend/index.html). */
const SITE_SCHEMA = {
  "@context": "https://schema.org",
  "@graph": [
    {
      "@type": "Organization",
      "@id": `${SITE}/#organization`,
      name: SITE_NAME,
      url: SITE,
      logo: OG_IMAGE,
      description:
        "Open-source Chrome extension manager with built-in security and privacy checks. Scans an extension’s permissions, code and publisher disclosures, and gives a verdict (Allow, Needs review, or Block) with evidence for every finding.",
      sameAs: ["https://github.com/ExtensionShield/ExtensionShield"],
    },
    {
      "@type": "WebSite",
      "@id": `${SITE}/#website`,
      name: SITE_NAME,
      url: SITE,
      publisher: { "@id": `${SITE}/#organization` },
    },
  ],
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en" className={`${dmSans.variable} ${jetBrainsMono.variable}`}>
      <body>
        <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: serializeJsonLd(SITE_SCHEMA) }} />
        <a className="skip-link" href="#main">
          Skip to content
        </a>
        <SiteHeader />
        <main id="main" tabIndex={-1}>{children}</main>
        <SiteFooter />
        <Analytics />
        {/* Only once sign-in has moved here: before that the current site still uses its stored session. */}
        {authConfigured && isLive("auth") && <SessionHandover />}
      </body>
    </html>
  );
}
