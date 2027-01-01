import type { Metadata } from "next";
import { notFound } from "next/navigation";
import { Suspense } from "react";
import { RecentReports } from "@/components/report/RecentReports";
import { ReportPage, UnavailableReport } from "@/components/report/ReportPage";
import { ScanProgress } from "@/components/scan/ScanProgress";
import { VerdictNotice } from "@/components/scan/VerdictNotice";
import styles from "@/components/scan/Scan.module.css";
import { StatusPage } from "@/components/status/StatusPage";
import { scanMetadata } from "@/scan/metadata";
import { getReport, isExtensionId } from "@/scan/server";

type Props = { params: Promise<{ id: string }> };

/** Reports change with every scan: always read live, never cached or indexed. */
export const dynamic = "force-dynamic";

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { id } = await params;
  const result = await getReport(id);
  const path = `/scan/results/${id}`;
  if (result.kind === "report") {
    const { name } = result.report;
    return scanMetadata({
      path,
      title: `${name} — Security Report`,
      description: `Verdict, permissions, site access, network destinations and code signals for ${name}, with the evidence behind each finding.`,
      index: false,
    });
  }
  const title = result.kind === "missing" && result.running ? "Scan in progress" : result.kind === "missing" && result.rescan ? "Rescan needed" : "Report unavailable";
  return scanMetadata({ path, title, description: "Extension scan report.", index: false });
}

/**
 * A scanned extension's report, server-rendered from the scan API. While a
 * scan runs the page follows it and shows the report when it is done. A
 * report the API no longer serves asks for a rescan; anything else is a 404.
 */
export default async function ScanResultPage({ params }: Props) {
  const { id } = await params;
  const result = await getReport(id);

  if (result.kind === "report") {
    const { report } = result;
    return report.kind === "report" ? <><VerdictNotice /><ReportPage r={report} more={<Suspense fallback={null}><RecentReports id={id} /></Suspense>} /></> : <UnavailableReport r={report} />;
  }

  if (result.kind === "error") {
    return (
      <StatusPage
        code={503}
        title="We’re down right now"
        text="We’ll be back soon. Please try again in a few minutes."
      />
    );
  }

  if (result.running && isExtensionId(id)) {
    return (
      <div className={styles.page}>
        <h1 className={styles.title}>Scan in progress</h1>
        <ScanProgress id={id} start={false} />
      </div>
    );
  }

  if (result.rescan && isExtensionId(id)) {
    return (
      <div className={styles.page}>
        <div className={styles.intro}>
          <p className={styles.eyebrow}>Extension report</p>
          <h1 className={styles.title}>Rescan needed</h1>
          <p>
            The saved report for <span className={styles.mono}>{id}</span> came from an older scanner version and its
            evidence no longer supports a verdict. A fresh scan gives the current verdict and assessments.
          </p>
          <p className={styles.actions}>
            <a className="button" href={`/scan?url=${id}`}>Scan it again</a>
            <a href="/research/methodology">How we decide</a>
          </p>
        </div>
      </div>
    );
  }

  notFound();
}
