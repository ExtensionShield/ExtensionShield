import type { Metadata } from "next";
import { redirect } from "next/navigation";
import { signedIn } from "@/auth/session";
import { HistoryTable } from "@/components/account/HistoryTable";
import { RescanPending } from "@/components/account/RescanPending";
import a from "@/components/account/Account.module.css";
import styles from "@/components/scan/Scan.module.css";
import { getScanHistory } from "@/scan/server";

export const dynamic = "force-dynamic";

export const metadata: Metadata = {
  title: "Scan History | ExtensionShield",
  description: "Your Chrome extension scans and their reports.",
  robots: { index: false, follow: false },
};

type Props = { searchParams: Promise<{ q?: string | string[]; signin?: string | string[] }> };

const SIGN_IN = "/auth/sign-in?next=%2Fscan%2Fhistory";

/** The signed-in user's scans, read on the server with their session. */
export default async function ScanHistoryPage({ searchParams }: Props) {
  const params = await searchParams;
  const session = await signedIn();
  // ?signin opened the sign-in dialog on the current site; it opens the sign-in page here.
  if (!session && params.signin !== undefined) redirect(SIGN_IN);
  if (!session) {
    return (
      <div className={styles.page}>
        <div className={styles.intro}>
          <p className={styles.eyebrow}>Scan history</p>
          <h1 className={styles.headline}>Your scans, in one place.</h1>
        </div>
        <div className={a.gate}>
          <p>Sign in to see every extension you have scanned while signed in.</p>
          <a className={a.button} href={SIGN_IN}>
            Sign in
          </a>
        </div>
      </div>
    );
  }

  const q = typeof params.q === "string" ? params.q.trim().slice(0, 100) : "";
  const result = await getScanHistory(session.token);
  const rows = result.kind === "ok" ? result.rows : [];
  const term = q.toLowerCase();
  const shown = term ? rows.filter((r) => r.name.toLowerCase().includes(term) || r.id.toLowerCase().includes(term)) : rows;
  const pending = rows.flatMap((r) => (r.status === "rescan" ? [r.id] : []));

  return (
    <div className={styles.page}>
      <div className={styles.intro}>
        <p className={styles.eyebrow}>Scan history</p>
        <h1 className={styles.headline}>Review your scanned Chrome extensions.</h1>
        <p>
          Every extension you scan while signed in appears here. <a href="/settings">Account settings</a>
        </p>
      </div>
      {result.kind === "error" && (
        <p className={a.empty} role="alert">
          Your scan history could not be loaded. Please try again in a moment.
        </p>
      )}
      {result.kind === "off" && <p className={a.empty}>Scan history is not available on this server.</p>}
      {result.kind === "signed-out" && (
        <div className={a.gate}>
          <p>Your session has expired. Sign in again to see your scans.</p>
          <a className={a.button} href={SIGN_IN}>
            Sign in
          </a>
        </div>
      )}
      {result.kind === "ok" && (
        <>
          <div className={a.toolbar}>
            <p className={a.count}>
              {shown.length === rows.length ? `${rows.length} scans` : `${shown.length} of ${rows.length} scans`}
            </p>
            <form className={a.search} role="search" action="/scan/history">
              <label htmlFor="history-q" className="visually-hidden">
                Search your scans
              </label>
              <input id="history-q" name="q" type="search" defaultValue={q} placeholder="Search by name or ID" />
            </form>
          </div>
          {shown.length ? (
            <HistoryTable rows={shown} />
          ) : (
            <p className={a.empty}>
              {rows.length ? (
                "No scans match that search."
              ) : (
                <>
                  No scans yet. <a href="/scan">Scan an extension</a> while signed in and it will appear here.
                </>
              )}
            </p>
          )}
          {pending.length > 0 && <RescanPending ids={pending} />}
        </>
      )}
    </div>
  );
}
