import type { Metadata, Viewport } from "next";
import { SITE, SITE_NAME } from "@/lib/site";
import "./globals.css";

export const metadata: Metadata = {
  metadataBase: new URL(SITE),
  applicationName: SITE_NAME,
  icons: { icon: "/_web/favicon-32x32.png" },
};

export const viewport: Viewport = {
  themeColor: "#0b0f14",
};

/*
 * Links to routes this app does not own (scanner, reports, other pages) are
 * plain <a> elements, not next/link: during the migration those paths are
 * served by the existing Vite site, so client-side navigation or prefetch
 * inside Next.js would hit a 404.
 */
function SiteHeader() {
  return (
    <header className="site-header">
      <a className="brand" href="/">
        {/* eslint-disable-next-line @next/next/no-img-element */}
        <img src="/_web/extension-shield-logo.svg" alt="" width={24} height={24} />
        {SITE_NAME}
      </a>
      <nav aria-label="Primary">
        <a href="/scan">Scan</a>
        <a href="/guides">Guides</a>
        <a href="/research">Research</a>
        <a href="/research/methodology">Methodology</a>
      </nav>
    </header>
  );
}

function SiteFooter() {
  return (
    <footer className="site-footer">
      <p>
        {SITE_NAME} is an open-source Chrome extension scanner.{" "}
        <a href="/open-source">Open source</a> · <a href="/privacy-policy">Privacy</a> · <a href="/about">About</a>
      </p>
    </footer>
  );
}

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>
        <a className="skip-link" href="#main">
          Skip to content
        </a>
        <SiteHeader />
        <main id="main">{children}</main>
        <SiteFooter />
      </body>
    </html>
  );
}
