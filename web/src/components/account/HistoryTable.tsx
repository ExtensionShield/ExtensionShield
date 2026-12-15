import { ExtensionIcon } from "@/components/report/ExtensionIcon";
import { CheckPips } from "@/components/scan/CheckPips";
import s from "@/components/scan/RecentScans.module.css";
import type { HistoryRow } from "@/scan/server";

const TONE = { ALLOW: "allow", NEEDS_REVIEW: "review", BLOCK: "block" } as const;

const date = (iso: string | null) => {
  if (!iso) return null;
  const d = new Date(iso);
  return Number.isNaN(d.getTime())
    ? null
    : new Intl.DateTimeFormat("en-US", { month: "short", day: "numeric", year: "numeric", timeZone: "UTC" }).format(d);
};

/** The signed-in user's scans, newest first, in the same table as the recent public reports. */
export function HistoryTable({ rows }: { rows: HistoryRow[] }) {
  return (
    <table className={s.table}>
      <thead>
        <tr>
          <th scope="col">Extension</th>
          <th scope="col" data-col="checks">Checks</th>
          <th scope="col">Verdict</th>
        </tr>
      </thead>
      <tbody>
        {rows.map((r) => (
          <tr key={`${r.status}:${r.id}`}>
            <th scope="row">
              <span className={s.ext}>
                <ExtensionIcon src={`/api/scan/icon/${encodeURIComponent(r.id)}`} className={s.icon} />
                <span className={s.name}>
                  {r.status === "unavailable" ? <span>{r.name}</span> : <a href={`/scan/results/${encodeURIComponent(r.id)}`}>{r.name}</a>}
                  {date(r.scannedAt) && <time dateTime={r.scannedAt ?? undefined}>Scanned {date(r.scannedAt)}</time>}
                </span>
              </span>
            </th>
            <td data-col="checks">
              {r.status === "report" && r.checks ? (
                <span className={s.checks}>
                  <CheckPips checks={r.checks} />
                </span>
              ) : (
                "–"
              )}
            </td>
            <td>
              {r.status === "report" ? (
                <span className={s.verdict} data-tone={TONE[r.verdict]}>{r.verdictLabel}</span>
              ) : r.status === "rescan" ? (
                <span title="This report is missing or incomplete and is being re-run">Rescanning…</span>
              ) : (
                <span title="This scan can't be shown and can't be re-fetched from the Chrome Web Store">Unavailable</span>
              )}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
