import type { Metadata } from "next";
import { UploadWorkspace } from "@/components/upload/UploadWorkspace";
import s from "@/components/upload/Upload.module.css";
import styles from "@/components/scan/Scan.module.css";
import { scanMetadata } from "@/scan/metadata";

export const metadata: Metadata = scanMetadata({
  path: "/scan/upload",
  title: "Inspect CRX and ZIP Files",
  description: "Open a Chrome extension CRX or ZIP archive and inspect its manifest and source files on your device.",
  index: true,
});

// Rendered per request: its scripts carry the nonce of the strict policy (src/lib/csp.ts).
export const dynamic = "force-dynamic";

/** Open a CRX or ZIP and read its files in the browser. Nothing is uploaded. */
export default function ScanUploadPage() {
  return (
    <div className={styles.page}>
      <UploadWorkspace />
      <p className={s.footnote}>
        <a href="/scan">Or run a free extension risk check</a>
      </p>
    </div>
  );
}
