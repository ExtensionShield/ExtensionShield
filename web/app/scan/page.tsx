import type { Metadata } from "next";
import { Suspense } from "react";
import { ScanBox } from "@/components/home/ScanBox";
import { EXTENSION_LISTING } from "@/lib/site";
import { RecentScans, RecentScansLoading, recentPage } from "@/components/scan/RecentScans";
import { ScanFrame } from "@/components/scan/ScanFrame";
import { ScanProgress } from "@/components/scan/ScanProgress";
import { VerdictNotice } from "@/components/scan/VerdictNotice";
import styles from "@/components/scan/Scan.module.css";
import { extensionIdFrom } from "@/lib/extension-id";
import { scanMetadata } from "@/scan/metadata";

type Props = { searchParams: Promise<{ url?: string | string[]; page?: string | string[] }> };

const DESCRIPTION =
  "Scan a Chrome extension before you install it. Check its security and privacy: what it can access, what its code could do, and a clear verdict. Free, no signup.";

const requested = (url: string | string[] | undefined) => (typeof url === "string" ? url.slice(0, 500) : "");

export async function generateMetadata({ searchParams }: Props): Promise<Metadata> {
  const { url: rawUrl, page } = await searchParams;
  const url = requested(rawUrl);
  // /scan?url=… starts a scan, and ?page= moves through the list: same canonical, never indexed.
  return scanMetadata({ path: "/scan", title: "Chrome Extension Security Scanner & Privacy Check", description: DESCRIPTION, index: !url && page === undefined });
}

/**
 * The scanner. The field takes a store link or ID (or a name, to find an
 * existing report). Submitting it reloads this page with ?url=…, which starts
 * the scan and opens the report when it is ready.
 */
export default async function ScanPage({ searchParams }: Props) {
  const { url: rawUrl, page: rawPage } = await searchParams;
  const url = requested(rawUrl);
  const page = recentPage(rawPage);
  const id = url ? extensionIdFrom(url) : null;
  return (
    <>
      <VerdictNotice />
      <div className={styles.band}>
        <div className={styles.frame}>
          <h1 className={styles.heading}>Check a Chrome extension’s <span>security and privacy</span></h1>
          <div className={styles.window}>
            <div className={styles.toolbar}>
              <ScanBox
                key={`field-${url}`}
                label="Chrome Web Store link, extension ID or name"
                placeholder="Paste a link or type a name"
                submitLabel="Scan"
                initialValue={url}
                search
              />
              <a className={styles.upload} href="/scan/upload">Open a CRX or ZIP</a>
            </div>
            {url && id === undefined && (
              <p className={styles.wrong} role="alert">
                That is not a Chrome Web Store link or extension ID. Paste the link from the extension’s store page.
              </p>
            )}
            {id && <ScanFrame key={id}><ScanProgress id={id} start /></ScanFrame>}
            <div id="recent-scans" className={styles.recent}>
              <Suspense key={page} fallback={<RecentScansLoading />}>
                <RecentScans page={page} />
              </Suspense>
            </div>
            <p className={styles.manage}>
              Already have extensions? <a href={EXTENSION_LISTING.url}>Manage them with ExtensionShield for Chrome</a>
            </p>
          </div>
        </div>
      </div>
    </>
  );
}
