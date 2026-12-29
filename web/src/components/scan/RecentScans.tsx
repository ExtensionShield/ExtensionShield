import type React from "react";
import { LEVEL_LABEL, type Level } from "@/report/model/decisionTable";
import { LAYER_TEXT } from "@/report/layerText";
import { ExtensionIcon } from "@/components/report/ExtensionIcon";
import { getRecentScans, recentCount, SHORT_LIST, type RecentScan } from "@/scan/server";
import { CheckPips } from "./CheckPips";
import { Pages, pageNumber } from "./Pages";
import { ScanGrid, ScanGridLoading } from "./ScanGrid";
import { VerdictLabel } from "./VerdictLabel";
import s from "./RecentScans.module.css";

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

/** The most reports the API lists at once, so the pages end there. */
const LISTED = 60;
/** Fills the grid's rows at four, three and two cards across. */
const CARDS = SHORT_LIST;

export const recentHref = (page: number) => `/scan${page > 1 ? `?page=${page}` : ""}#recent-scans`;

/** The page of recent scans asked for with ?page=. */
export const recentPage = (raw: string | string[] | undefined) => pageNumber(raw, LISTED, CARDS);

/**
 * The latest public reports, newest first, twelve a page. Read on the server.
 * The first page asks the API for twelve reports only; the full list, which is
 * far larger, is read when someone opens a later page. When the scan API is
 * unavailable the first page leaves the grid out rather than show it empty.
 */
export async function RecentScans({ page = 1 }: { page?: number }) {
  const rows = await getRecentScans(page > 1 ? LISTED : CARDS);
  if (!rows.length) {
    return page > 1 ? <p className={s.failed}>These reports didn’t load. <a href={recentHref(1)}>Back to the latest scans</a></p> : null;
  }
  const total = page > 1 ? rows.length : rows.length < CARDS ? rows.length : recentCount(LISTED) ?? LISTED;
  const shown = pageNumber(String(page), total, CARDS);
  return (
    <ScanGrid rows={rows.slice((shown - 1) * CARDS, shown * CARDS)}>
      <Pages page={shown} pages={Math.ceil(total / CARDS)} href={recentHref} label="Recent scans pages" />
    </ScanGrid>
  );
}

export const RecentScansLoading = () => <ScanGridLoading cards={CARDS} />;

/** Public reports as a table with their checks and verdicts: the community review queue. */
export function ScanTable({ rows, id, title, note, children }: {
  rows: RecentScan[];
  id: string;
  title: string;
  note?: string;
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
        {note && <p className={s.note}>{note}</p>}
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
              {showRating && <td data-col="rating">{!r.rating ? "–" : <>{r.rating.toFixed(1)} <span aria-hidden="true">★</span></>}</td>}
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
                <VerdictLabel verdict={r.verdict} label={r.verdictLabel} />
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {children}
    </section>
  );
}
