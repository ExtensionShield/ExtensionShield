"use client";

import { useEffect, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { DOWN, scanState, startScan } from "@/scan/client";
import styles from "./Scan.module.css";

/**
 * A scan in progress. With `start` it first asks the API to scan (on /scan);
 * without, it only follows a scan that is already running (on the report
 * page). The API reports no stages, so the panel says what a scan does, not
 * which step it is on. When the report is ready it opens it.
 */
const POLL_MS = 3000;
const GIVE_UP_MS = 10 * 60 * 1000;
/** A restart of the API takes a minute or two. After that the page says that we are down. */
const DOWN_AFTER_MS = 2 * 60 * 1000;

type View =
  | { kind: "starting" }
  | { kind: "running" }
  | { kind: "done" }
  | { kind: "stopped"; message: string; retry: boolean };

const STEPS = [
  "Download the package from the Chrome Web Store",
  "Read the manifest: permissions and site access",
  "Analyze the code for network and data patterns",
  "Check the publisher’s store disclosures",
  "Decide Allow, Needs review or Block from the evidence",
];

export function ScanProgress({ id, start }: { id: string; start: boolean }) {
  const router = useRouter();
  const [view, setView] = useState<View>(start ? { kind: "starting" } : { kind: "running" });
  const [attempt, setAttempt] = useState(0);
  const [startedAt, setStartedAt] = useState(() => Date.now());
  const [now, setNow] = useState(startedAt);
  // React runs effects twice in development; one scan request per attempt.
  const requested = useRef(-1);

  useEffect(() => {
    let stop = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let downSince: number | null = null;
    const controller = new AbortController();
    const finish = () => {
      setView({ kind: "done" });
      if (start) router.replace(`/scan/results/${id}`);
      else router.refresh();
    };

    const poll = async () => {
      if (stop) return;
      if (Date.now() - startedAt > GIVE_UP_MS) {
        setView({ kind: "stopped", message: "This scan is taking longer than usual. Open this page again later to see the report.", retry: false });
        return;
      }
      try {
        const state = await scanState(id, controller.signal);
        if (stop) return;
        if (state.kind === "completed") return finish();
        if (state.kind === "failed") return setView({ kind: "stopped", message: state.message, retry: true });
        downSince = state.kind === "down" ? (downSince ?? Date.now()) : null;
        if (downSince && Date.now() - downSince > DOWN_AFTER_MS) return setView({ kind: "stopped", message: DOWN, retry: true });
        // "unknown": the API has no running scan, so the report may already be there.
        if (state.kind === "unknown" && !start) return finish();
      } catch {
        if (stop) return;
      }
      timer = setTimeout(poll, POLL_MS);
    };

    const run = async () => {
      if (start && requested.current !== attempt) {
        requested.current = attempt;
        const result = await startScan(id);
        if (stop) return;
        if (result.kind === "ready") return finish();
        if (result.kind === "limited") {
          const wait = result.retryAfterSeconds ? ` You can try again in about ${Math.ceil(result.retryAfterSeconds / 60)} min.` : "";
          return setView({ kind: "stopped", message: `${result.message}${wait}`, retry: false });
        }
        if (result.kind === "failed") return setView({ kind: "stopped", message: result.message, retry: true });
        setView({ kind: "running" });
      }
      timer = setTimeout(poll, start ? POLL_MS : 0);
    };
    void run();
    return () => {
      stop = true;
      clearTimeout(timer);
      controller.abort();
    };
  }, [id, start, attempt, startedAt, router]);

  useEffect(() => {
    if (view.kind !== "starting" && view.kind !== "running") return;
    const t = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(t);
  }, [view.kind]);

  const seconds = Math.max(0, Math.round((now - startedAt) / 1000));
  const active = view.kind === "starting" || view.kind === "running" || view.kind === "done";
  const status =
    view.kind === "starting" ? "Starting the scan…"
    : view.kind === "running" ? "Scanning. This usually takes under a minute."
    : view.kind === "done" ? "The report is ready. Opening it…"
    : view.message;

  return (
    <section className={styles.progress} aria-labelledby="scan-progress-title" data-state={view.kind}>
      <h2 id="scan-progress-title" className={styles.progressTitle}>
        {view.kind === "stopped" ? "The scan stopped" : "Scanning extension"} <span className={styles.mono}>{id}</span>
      </h2>
      {active && (
        <div className={styles.bar} role="progressbar" aria-label="Scan progress" aria-valuetext={status}>
          <span />
        </div>
      )}
      <p className={styles.status} role="status">{status}</p>
      {active && <p className={styles.elapsed}>{seconds} s elapsed</p>}
      {view.kind === "stopped" && (
        <p className={styles.actions}>
          {view.retry && (
            <button
              type="button"
              className="button"
              onClick={() => {
                const t = Date.now();
                setStartedAt(t);
                setNow(t);
                setView(start ? { kind: "starting" } : { kind: "running" });
                if (start) setAttempt((a) => a + 1);
                else router.push(`/scan?url=${id}`);
              }}
            >
              Try again
            </button>
          )}
          <a href="/scan">Scan another extension</a>
        </p>
      )}
      <h3 className={styles.stepsTitle}>What a scan does</h3>
      <ol className={styles.steps}>
        {STEPS.map((s) => <li key={s}>{s}</li>)}
      </ol>
    </section>
  );
}
