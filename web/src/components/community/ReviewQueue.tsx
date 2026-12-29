import { PAGE_SIZE, Pages, pageNumber } from "@/components/scan/Pages";
import { ScanTable } from "@/components/scan/RecentScans";
import { VerdictLabel } from "@/components/scan/VerdictLabel";
import type { RecentScan } from "@/scan/server";
import s from "./Community.module.css";

export const QUEUE_PAGE_SIZE = PAGE_SIZE;

/** /community links: the queue tab and its pages. */
export const queueHref = (page = 1) => (page > 1 ? `/community?tab=queue&page=${page}` : "/community?tab=queue");

export const queuePage = pageNumber;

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
      <Pages page={page} pages={pages} href={queueHref} label="Review queue pages" note={(n) => (n > 1 && !signedIn ? "sign in required" : null)} />
    </ScanTable>
  );
}

/** The queue's first few entries, beside the leaderboard. */
export function QueuePreview({ rows }: { rows: RecentScan[] }) {
  return (
    <section className={s.panel} aria-labelledby="queue-preview-heading">
      <h2 id="queue-preview-heading">
        Review queue
      </h2>
      {rows.length ? (
        <>
          <ul className={s.preview}>
            {rows.map((r) => (
              <li key={r.id}>
                <a href={`/scan/results/${r.id}`}>{r.name}</a>
                <VerdictLabel verdict={r.verdict} label={r.verdictLabel} />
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
