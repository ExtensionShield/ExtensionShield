"use client";

import dynamic from "next/dynamic";
import { usePathname } from "next/navigation";
import { useEffect, useState, type ReactNode } from "react";
import { VerdictNotice } from "@/components/scan/VerdictNotice";
import styles from "@/components/scan/Scan.module.css";
import { accessToken } from "@/auth/token";
import { fetchPrivateReport, reportIdFromPath } from "@/report/privateReport";
import type { ReportPageView } from "@/report/view";

// Loaded only when a signed-in owner's report comes back.
const ReportPage = dynamic(() => import("./ReportPage").then((m) => m.ReportPage));
const UnavailableReport = dynamic(() => import("./ReportPage").then((m) => m.UnavailableReport));

type State =
  | { kind: "public" }
  | { kind: "loading" }
  | { kind: "report"; view: ReportPageView }
  | { kind: "older"; id: string };

/**
 * The report 404. The server renders `fallback` (status 404, as for any
 * visitor); in a signed-in browser (this site's cookie session, or the current
 * site's stored one) it asks the scan API again as that user, and shows the
 * report if it is theirs.
 */
export function PrivateReport({ fallback }: { fallback: ReactNode }) {
  const pathname = usePathname();
  const [state, setState] = useState<State>({ kind: "public" });

  useEffect(() => {
    const id = reportIdFromPath(pathname);
    if (!id) return;
    let live = true;
    (async () => {
      const token = await accessToken({ legacy: true });
      if (!token || !live) return;
      setState({ kind: "loading" });
      try {
        const result = await fetchPrivateReport(id, token);
        if (!live) return;
        if (result.kind === "older") return setState({ kind: "older", id });
        if (result.kind === "report") {
          const { buildReportView } = await import("@/report/view");
          const view = buildReportView(result.body, id);
          if (live) setState(view ? { kind: "report", view } : { kind: "public" });
          return;
        }
        setState({ kind: "public" });
      } catch {
        if (live) setState({ kind: "public" });
      }
    })();
    return () => {
      live = false;
    };
  }, [pathname]);

  if (state.kind === "report") {
    const { view } = state;
    return view.kind === "report" ? <><VerdictNotice /><ReportPage r={view} /></> : <UnavailableReport r={view} />;
  }
  if (state.kind === "loading") {
    return (
      <div className={styles.page} aria-busy="true">
        <p className={styles.eyebrow}>Extension report</p>
        <p>Loading your report…</p>
      </div>
    );
  }
  if (state.kind === "older") {
    return (
      <div className={styles.page}>
        <div className={styles.intro}>
          <p className={styles.eyebrow}>Private report</p>
          <h1 className={styles.title}>Saved by an older scanner</h1>
          <p>
            The saved report for <span className={styles.mono}>{state.id}</span> came from an older scanner version and
            its evidence no longer supports a verdict, so it can’t be shown.
          </p>
          <p className={styles.actions}>
            <a href="/scan/history">Scan history</a>
            <a href="/research/methodology">How we decide</a>
          </p>
        </div>
      </div>
    );
  }
  return fallback;
}
