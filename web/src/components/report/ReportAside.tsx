import type { ReactNode } from "react";
import type { ReportPageView } from "@/report/view";
import { Icon } from "./Icons";
import { Rescan } from "./Rescan";
import { formatDate } from "./formatDate";
import s from "./ReportAside.module.css";
import button from "./Rescan.module.css";

type Report = Extract<ReportPageView, { kind: "report" }>;

/** The store writes "December 31, 2026"; the other dates here read "Dec 31, 2026". */
const shortMonth = (date: string) => date.replace(/^(January|February|March|April|June|July|August|September|October|November|December)\b/, (m) => m.slice(0, 3));

/** Beside both views: the extension's facts with the way to scan it again, then other reports. */
export function ReportAside({ r, more }: { r: Report; more?: ReactNode }) {
  const { facts } = r;
  const rows: [string, string | null][] = [
    ["Users", facts.users !== null ? facts.users.toLocaleString("en-US") : null],
    ["Rating", facts.rating !== null ? `${facts.rating.toFixed(1)} of 5${facts.ratingCount ? ` (${facts.ratingCount.toLocaleString("en-US")})` : ""}` : null],
    [facts.versionLabel, facts.version],
    ["Last updated", facts.updated && shortMonth(facts.updated)],
  ];
  const pdf = (
    <a className={button.action} href={`/api/scan/report/${r.extensionId}`} rel="nofollow" aria-label="Download PDF" title="Download PDF">
      <Icon name="download" size={17} /> {r.outdated ? "Download PDF" : "PDF"}
    </a>
  );
  return (
    <aside className={s.aside} aria-label="About the extension">
      <section className={s.card} aria-labelledby="aside-facts">
        <h2 id="aside-facts">About this extension</h2>
        <dl className={s.facts}>
          {rows.map(([k, v]) => v && <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}
          {facts.scannedAt && (
            <div>
              <dt>Last scanned</dt>
              {/* Dates are shown in UTC: the page is rendered on the server. */}
              <dd><time dateTime={facts.scannedAt} title={`${facts.scannedAt.slice(0, 16).replace("T", " ")} UTC`}>{formatDate(facts.scannedAt)}</time></dd>
            </div>
          )}
        </dl>
        {r.outdated ? pdf : <Rescan id={r.extensionId} outdated={null}>{pdf}</Rescan>}
      </section>
      {more}
    </aside>
  );
}
