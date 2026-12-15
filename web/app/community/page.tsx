import { Leaderboard } from "@/components/community/Leaderboard";
import { QueuePreview, queueHref, queuePage, ReviewQueue } from "@/components/community/ReviewQueue";
import s from "@/components/community/Community.module.css";
import { PageView, pageMetadata } from "@/components/pages/PageRoute";
import { currentUser } from "@/auth/server";
import { getRecentScans } from "@/scan/server";
import { GITHUB_REPO } from "@/lib/github";
import { isLive } from "../../edge/routes.config";

const PATH = "/community";

// The tab, the queue page and sign-in come from the request.
export const dynamic = "force-dynamic";

export const generateMetadata = () => pageMetadata(PATH);

/** The API's cap on /api/recent: the queue shows at most this many reports. */
const QUEUE_SIZE = 60;
/** The leaderboard tab shows only the first few. */
const PREVIEW_SIZE = 3;

/** Sign-in for the review queue. Until sign-in moves here, it is the current site's. */
const signInHref = (next: string) => (isLive("auth") ? `/auth/sign-in?next=${encodeURIComponent(next)}` : "/scan/history?signin");

/**
 * The community page from Drupal, then two tabs: code contributors with a
 * preview of the review queue, and the queue itself.
 */
export default async function CommunityPage({ searchParams }: { searchParams: Promise<{ tab?: string | string[]; page?: string | string[] }> }) {
  const { tab, page: rawPage } = await searchParams;
  const queue = tab === "queue";
  // Each limit is a separate cached read; the leaderboard tab asks for only the rows it shows.
  const [rows, user] = await Promise.all([getRecentScans(queue ? QUEUE_SIZE : PREVIEW_SIZE), currentUser()]);
  const signedIn = Boolean(user);
  const page = queuePage(rawPage, rows.length);
  // Reviewing needs an account: signed out, "Start reviewing" leads to sign-in.
  const startReviewing = signedIn ? queueHref() : signInHref(queueHref());

  return (
    <PageView path={PATH}>
      <nav className={s.tabs} aria-label="Community sections">
        <a href={PATH} aria-current={queue ? undefined : "page"}>Leaderboard</a>
        <a href={queueHref()} aria-current={queue ? "page" : undefined}>Review queue</a>
      </nav>
      {queue ? (
        <>
          <ReviewQueue rows={rows} page={page} signedIn={signedIn} signInHref={signInHref(queueHref(page))} />
          <a className={s.help} href={`https://github.com/${GITHUB_REPO}`} target="_blank" rel="noopener noreferrer">
            Learn how findings enter the queue <span aria-hidden="true">↗</span>
          </a>
        </>
      ) : (
        <div className={s.grid}>
          <div>
            <Leaderboard />
            <div className={s.cta}>
              <div>
                <p><strong>Help review extension findings</strong></p>
                <p className={s.muted}>Pick a report from the queue, check its evidence, and help verify extension risks.</p>
              </div>
              <a className="button" href={startReviewing}>
                Start reviewing <span aria-hidden="true">→</span>
              </a>
            </div>
          </div>
          <aside>
            <QueuePreview rows={rows} />
          </aside>
        </div>
      )}
    </PageView>
  );
}
