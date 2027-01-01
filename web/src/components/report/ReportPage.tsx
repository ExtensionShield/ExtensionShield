import type { ReactNode } from "react";
import type { ReportPageView } from "@/report/view";
import { ExtensionIcon } from "./ExtensionIcon";
import { Feedback } from "./Feedback";
import { DecisionDetails, FullReport } from "./FullReport";
import { Icon } from "./Icons";
import { ReportAside } from "./ReportAside";
import { ReportSummary } from "./ReportSummary";
import { ReportViewSwitch } from "./ReportViewSwitch";
import { VerdictCard } from "./VerdictCard";
import s from "./Report.module.css";

type Report = Extract<ReportPageView, { kind: "report" }>;

function Crumbs({ name }: { name: string }) {
  return (
    <nav className={s.crumbs} aria-label="Breadcrumb">
      <a href="/">Home</a>
      <Icon name="chevronRight" size={14} />
      <a href="/scan">Scan results</a>
      <Icon name="chevronRight" size={14} />
      <span aria-current="page">{name}</span>
    </nav>
  );
}

/**
 * A scanned extension's report. The verdict comes first, with the facts beside
 * it. Under it is a plain summary, and behind the switch the full report, which
 * uses the whole width: the three checks, every finding with what it rests on,
 * and the evidence and technical details.
 * Both views are in the page, and everything shown comes from buildReportView().
 * `more` is another card for the side, which only the public page has.
 */
export function ReportPage({ r, more }: { r: Report; more?: ReactNode }) {
  return (
    <article className={s.page} aria-labelledby="report-title">
      <Crumbs name={r.name} />

      <header className={s.identity} id="overview">
        <ExtensionIcon src={r.icon} className={s.icon} />
        <div className={s.names}>
          <h1 id="report-title" className={s.title}>{r.name}</h1>
          <a className={s.store} href={r.storeUrl} rel="noopener noreferrer nofollow" target="_blank">Chrome Web Store <Icon name="external" size={13} /></a>
        </div>
        <ReportViewSwitch />
      </header>

      <div className={s.columns}>
        <div className={s.main}>
          <VerdictCard r={r} />
          <div className={s.summaryView} data-report-view="summary">
            <ReportSummary r={r} />
          </div>
          <div className={s.fullView} data-report-view="full" id="full-report">
            <DecisionDetails r={r} />
          </div>
        </div>
        <ReportAside r={r} more={more && <div className={s.summaryView}>{more}</div>} />
      </div>
      <div className={s.fullView} data-report-view="full">
        <FullReport r={r} />
      </div>

      <Feedback scanId={r.scanId} className={s.feedback} />
    </article>
  );
}

/** A listing the store no longer serves, or a scan that captured nothing. */
export function UnavailableReport({ r }: { r: Extract<ReportPageView, { kind: "unavailable" }> }) {
  return (
    <article className={s.page} aria-labelledby="report-title">
      <Crumbs name={r.name} />
      <section className={s.unavailable}>
        {/* eslint-disable-next-line @next/next/no-img-element */}
        <img src="/_web/img/extension-unavailable.svg" alt="" width={670} height={255} />
        <h1 id="report-title" className={s.title}>Extension not available</h1>
        <p>
          {r.historical
            ? "This Chrome Web Store item is currently unavailable. ExtensionShield has a historical scan for this extension, but the current listing can no longer be verified."
            : "This Chrome Web Store item is currently unavailable. It may have been removed, unpublished, or be temporarily inaccessible."}
        </p>
        <p className={s.actionsCenter}>
          <a className="button" href="/scan">Scan another extension</a>
          <a href={`/scan/results/${r.extensionId}`}>Try again</a>
        </p>
        <p className={s.muted}>
          {r.historical
            ? "No current verdict was generated or changed by this availability check."
            : "No current verdict was generated because the listing and package were unavailable."}
        </p>
        <p className={s.muted}>Extension ID: <code>{r.extensionId}</code></p>
      </section>
    </article>
  );
}
