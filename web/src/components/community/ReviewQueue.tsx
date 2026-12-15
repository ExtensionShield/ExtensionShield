import { ScanTable } from "@/components/scan/RecentScans";
import type { RecentScan } from "@/scan/server";
import s from "./Community.module.css";

export const QUEUE_PAGE_SIZE = 10;

/** /community links: the queue tab and its pages. */
export const queueHref = (page = 1) => (page > 1 ? `/community?tab=queue&page=${page}` : "/community?tab=queue");

/**
 * The page to show from ?page=: a whole number from 1 to the last page,
 * anything else is page 1.
 */
export function queuePage(raw: string | string[] | undefined, total: number): number {
  const pages = Math.max(1, Math.ceil(total / QUEUE_PAGE_SIZE));
  const n = typeof raw === "string" && /^[1-9][0-9]{0,2}$/.test(raw) ? Number(raw) : 1;
  return Math.min(n, pages);
}

/**
 * The review queue: recent public reports awaiting community review, ten a
 * page. As on the current site, the first page is public and later pages need
 * an account.
 */
export function ReviewQueue({ rows, page, signedIn, signInHref }: {
  rows: RecentScan[];
  page: number;
  signedIn: boolean;
  signInHref: string;
}) {
  if (!rows.length) {
    return (
      <section className={s.panel} aria-labelledby="queue-heading">
        <h2 id="queue-heading">Review queue</h2>
        <p className={s.muted}>No extensions to review yet. Scanned extensions awaiting community review will appear here.</p>
      </section>
    );
  }
  const pages = Math.ceil(rows.length / QUEUE_PAGE_SIZE);
  if (page > 1 && !signedIn) {
    return (
      <section className={s.panel} aria-labelledby="queue-heading">
        <h2 id="queue-heading">Review queue</h2>
        <p className={s.muted}>The first page of the queue is public. Sign in to see the rest.</p>
        <p>
          <a className="button" href={signInHref}>Sign in</a>{" "}
          <a href={queueHref(1)}>Back to page 1</a>
        </p>
      </section>
    );
  }
  const shown = rows.slice((page - 1) * QUEUE_PAGE_SIZE, page * QUEUE_PAGE_SIZE);
  return (
    <ScanTable rows={shown} id="queue-heading" title="Review queue" note={`${rows.length} recent public reports awaiting review`}>
      {pages > 1 && (
        <nav className={s.pages} aria-label="Review queue pages">
          {Array.from({ length: pages }, (_, i) => i + 1).map((n) =>
            n === page ? (
              <span key={n} aria-current="page">{n}</span>
            ) : (
              <a key={n} href={queueHref(n)}>
                {n}
                {n > 1 && !signedIn && <span className="visually-hidden"> (sign in required)</span>}
              </a>
            ),
          )}
        </nav>
      )}
    </ScanTable>
  );
}

/** The queue's first few entries, beside the leaderboard. */
export function QueuePreview({ rows }: { rows: RecentScan[] }) {
  return (
    <section className={s.panel} aria-labelledby="queue-preview-heading">
      <h2 id="queue-preview-heading">
        Review queue {rows.length > 0 && <span className={s.count}>{rows.length}</span>}
      </h2>
      {rows.length ? (
        <>
          <ul className={s.preview}>
            {rows.slice(0, 3).map((r) => (
              <li key={r.id}>
                <a href={`/scan/results/${r.id}`}>{r.name}</a>
                <span className={s.verdict} data-tone={r.verdict}>{r.verdictLabel}</span>
              </li>
            ))}
          </ul>
          <a href={queueHref()}>View full queue <span aria-hidden="true">→</span></a>
        </>
      ) : (
        <p className={s.muted}>No extensions to review yet.</p>
      )}
    </section>
  );
}
