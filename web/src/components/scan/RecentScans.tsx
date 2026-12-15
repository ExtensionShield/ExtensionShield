import type React from "react";
import { LEVEL_LABEL, type Level } from "@/report/model/decisionTable";
import { LAYER_TEXT } from "@/report/layerText";
import { ExtensionIcon } from "@/components/report/ExtensionIcon";
import { getRecentScans, type RecentScan } from "@/scan/server";
import { CheckPips } from "./CheckPips";
import s from "./RecentScans.module.css";

const TONE = { ALLOW: "allow", NEEDS_REVIEW: "review", BLOCK: "block" } as const;
const RANK: Record<Level, number> = { none: 0, note: 1, concern: 2, violation: 3 };

const date = (iso: string | null) => {
  if (!iso) return null;
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? null : new Intl.DateTimeFormat("en-US", { month: "short", day: "numeric", timeZone: "UTC" }).format(d);
};

const users = (n: number | null) =>
  n === null ? "–" : new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 }).format(n);

/** One line on what the three checks found: the worst level and where. */
function found(checks: NonNullable<RecentScan["checks"]>): string {
  const worst = Math.max(...checks.map((c) => RANK[c.level]));
  if (worst >= RANK.concern) {
    const where = checks.filter((c) => RANK[c.level] === worst).map((c) => LAYER_TEXT[c.dimension].name);
    const level = worst === RANK.violation ? LEVEL_LABEL.violation : LEVEL_LABEL.concern;
    return `${level} in ${where.length > 1 ? `${where.slice(0, -1).join(", ")} and ${where.at(-1)}` : where[0]}`;
  }
  if (checks.some((c) => c.coverage !== "complete")) return "Partly analyzed";
  return worst === RANK.note ? "Notes only" : LEVEL_LABEL.none;
}

/**
 * The latest public reports, newest first. Read on the server; when the scan
 * API is unavailable the list is left out rather than shown empty.
 */
export async function RecentScans() {
  const rows = await getRecentScans(10);
  if (!rows.length) return null;
  return <ScanTable rows={rows} id="recent-heading" title="Recent scans" note={`The ${rows.length} most recent public reports`} />;
}

/** A table of public reports with their checks and verdicts; also the community review queue. */
export function ScanTable({ rows, id, title, note, children }: {
  rows: RecentScan[];
  id: string;
  title: string;
  note: string;
  /** Shown under the table, such as page links. */
  children?: React.ReactNode;
}) {
  // A column no row has a value for is left out.
  const showUsers = rows.some((r) => r.users !== null);
  const showRating = rows.some((r) => r.rating !== null);
  return (
    <section className={s.section} aria-labelledby={id}>
      <div className={s.head}>
        <h2 id={id} className={s.title}>{title}</h2>
        <p className={s.note}>{note}</p>
      </div>
      <table className={s.table}>
        <thead>
          <tr>
            <th scope="col">Extension</th>
            {showUsers && <th scope="col" data-col="users">Users</th>}
            {showRating && <th scope="col" data-col="rating">Rating</th>}
            <th scope="col" data-col="checks">What the checks found</th>
            <th scope="col">Verdict</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => (
            <tr key={r.id}>
              <th scope="row">
                <span className={s.ext}>
                  <ExtensionIcon src={`/api/scan/icon/${r.id}`} className={s.icon} />
                  <span className={s.name}>
                    <a href={`/scan/results/${r.id}`}>{r.name}</a>
                    {date(r.scannedAt) && <time dateTime={r.scannedAt ?? undefined}>Scanned {date(r.scannedAt)}</time>}
                  </span>
                </span>
              </th>
              {showUsers && <td data-col="users">{users(r.users)}</td>}
              {showRating && <td data-col="rating">{r.rating === null ? "–" : <>{r.rating.toFixed(1)} <span aria-hidden="true">★</span></>}</td>}
              <td data-col="checks">
                {r.checks ? (
                  <span className={s.checks}>
                    <CheckPips checks={r.checks} />
                    <span>{found(r.checks)}</span>
                  </span>
                ) : (
                  "–"
                )}
              </td>
              <td>
                <span className={s.verdict} data-tone={TONE[r.verdict]}>{r.verdictLabel}</span>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {children}
      <p className={s.legend} aria-hidden="true">
        <span><CheckPips checks={[{ dimension: "security", level: "none", coverage: "complete" }]} decorative /> Nothing found or a note</span>
        <span><CheckPips checks={[{ dimension: "security", level: "concern", coverage: "complete" }]} decorative /> Concern</span>
        <span><CheckPips checks={[{ dimension: "security", level: "violation", coverage: "complete" }]} decorative /> Violation</span>
        <span><CheckPips checks={[{ dimension: "security", level: "none", coverage: "partial" }]} decorative /> Partly analyzed</span>
        <span>One mark each for Security, Privacy and Governance</span>
      </p>
    </section>
  );
}
