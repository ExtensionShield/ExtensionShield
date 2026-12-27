import type { Metadata } from "next";
import { Suspense } from "react";
import { ScanBox } from "@/components/home/ScanBox";
import { RecentScans } from "@/components/scan/RecentScans";
import { ScanProgress } from "@/components/scan/ScanProgress";
import { VerdictNotice } from "@/components/scan/VerdictNotice";
import styles from "@/components/scan/Scan.module.css";
import { extensionIdFrom } from "@/lib/extension-id";
import { scanMetadata } from "@/scan/metadata";

type Props = { searchParams: Promise<{ url?: string | string[] }> };

const DESCRIPTION =
  "Scan any Chrome extension by Web Store URL. Get a verdict (Allow, Needs review, or Block) with security, privacy, and governance evidence for every finding. Free, no signup.";

const requested = (url: string | string[] | undefined) => (typeof url === "string" ? url.slice(0, 500) : "");

export async function generateMetadata({ searchParams }: Props): Promise<Metadata> {
  const url = requested((await searchParams).url);
  // /scan?url=… starts a scan: same canonical, never indexed.
  return scanMetadata({ path: "/scan", title: "Scan a Chrome Extension — Free Security Report and Verdict", description: DESCRIPTION, index: !url });
}

/**
 * The scanner. The field takes a store link or ID (or a name, to find an
 * existing report). Submitting it reloads this page with ?url=…, which starts
 * the scan and opens the report when it is ready.
 */
export default async function ScanPage({ searchParams }: Props) {
  const url = requested((await searchParams).url);
  const id = url ? extensionIdFrom(url) : null;
  return (
    <>
      <VerdictNotice />
      <div className={styles.page}>
        <div className={styles.intro}>
          <h1 className={styles.headline}>Know what your Chrome extensions can access.</h1>
          <p>Paste a Chrome Web Store link, or search for an extension by name.</p>
        </div>
        <ScanBox
          key={url}
          label="Chrome Web Store link, extension ID or name"
          placeholder="Search extension name or paste Store URL"
          submitLabel="Scan"
          initialValue={url}
          search
        />
        {id && <ScanProgress key={id} id={id} start />}
        {url && id === undefined && (
          <p className={styles.muted} role="alert">
            That is not a Chrome Web Store link or extension ID. Paste the link from the extension’s store page.
          </p>
        )}
        <Suspense fallback={null}>
          <RecentScans />
        </Suspense>
      </div>
    </>
  );
}
