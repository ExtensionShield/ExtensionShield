import type { CSSProperties, ReactNode } from "react";
import { ExtensionIcon } from "@/components/report/ExtensionIcon";
import type { RecentScan } from "@/scan/server";
import { CheckPips } from "./CheckPips";
import { ScanCorners } from "./ScanFrame";
import { VerdictLabel } from "./VerdictLabel";
import s from "./ScanGrid.module.css";

const date = new Intl.DateTimeFormat("en-US", { month: "short", day: "numeric", timeZone: "UTC" });
const count = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 });

/** "70K users · 5.0 ★", leaving out what the store didn't tell us. */
function Popularity({ users, rating }: Pick<RecentScan, "users" | "rating">) {
  return (
    <span className={s.meta}>
      {users !== null && `${count.format(users)} ${users === 1 ? "user" : "users"}`}
      {users !== null && rating ? " · " : null}
      {rating ? <><span className="visually-hidden">rated </span>{rating.toFixed(1)} <span aria-hidden="true">★</span></> : null}
      {users === null && !rating && "New in the store"}
    </span>
  );
}

/**
 * Public reports as cards, like our extension's grid view: logo, name, users
 * and rating, the verdict and a mark for each check. The whole card opens the
 * report; the scan corners close around the one being pointed at.
 */
export function ScanGrid({ rows, children }: { rows: RecentScan[]; /** Shown under the cards, such as page links. */ children?: ReactNode }) {
  return (
    <section aria-labelledby="recent-heading">
      <h2 id="recent-heading" className={s.title}>Recent scans</h2>
      <ul className={s.grid}>
        {rows.map((r, i) => {
          const scanned = r.scannedAt && !Number.isNaN(Date.parse(r.scannedAt)) ? date.format(new Date(r.scannedAt)) : null;
          return (
            <li key={r.id} className={s.card} style={{ "--i": i } as CSSProperties}>
              <span className={s.top}>
                <ExtensionIcon src={`/api/scan/icon/${r.id}`} className={s.icon} />
                {scanned && <time dateTime={r.scannedAt ?? undefined}><span className="visually-hidden">Scanned </span>{scanned}</time>}
              </span>
              <a href={`/scan/results/${r.id}`} title={r.name}>{r.name}</a>
              <Popularity users={r.users} rating={r.rating} />
              <span className={s.result}>
                <VerdictLabel verdict={r.verdict} label={r.verdictLabel} />
                {r.checks && <CheckPips checks={r.checks} size="marks" />}
              </span>
              <ScanCorners />
            </li>
          );
        })}
      </ul>
      {children}
    </section>
  );
}

/** Keeps the grid's place while its reports are read. */
export function ScanGridLoading({ cards }: { cards: number }) {
  return (
    <div>
      <p className={s.title}>Recent scans</p>
      <span className="visually-hidden" role="status">Loading recent scans…</span>
      <div className={`${s.grid} ${s.loading}`} aria-hidden="true">
        {Array.from({ length: cards }, (_, i) => <span key={i} className={s.card}><i /><i /><i /></span>)}
      </div>
    </div>
  );
}
