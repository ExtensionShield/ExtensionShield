"use client";

import { useEffect, useRef, useState, useTransition } from "react";
import { useRouter } from "next/navigation";
import { DOWN, scanState, startScan } from "@/scan/client";
import s from "./Rescan.module.css";

const POLL_MS = 2500;
const MAX_WAIT_MS = 10 * 60 * 1000;

type View =
  | { kind: "idle" }
  | { kind: "asking" }
  | { kind: "scanning" }
  | { kind: "current" }
  | { kind: "done"; scanned: boolean }
  | { kind: "limited"; today: boolean; signIn: boolean; retryAfterSeconds: number | null }
  | { kind: "failed"; message: string };

/**
 * Asks for a new scan of a report. The API decides: it scans if the report is
 * from an older scanner or the store has a newer version, and otherwise says
 * that the saved report stands. The old report stays on the page meanwhile.
 */
export function Rescan({ id, outdated }: { id: string; outdated: "older" | "incomplete" | null }) {
  const router = useRouter();
  const [view, setView] = useState<View>({ kind: "idle" });
  const [refreshing, startRefresh] = useTransition();
  const active = useRef<AbortController | null>(null);
  useEffect(() => () => active.current?.abort(), []);

  /** Shows the saved report again. The strip says so only once the new one is on the page. */
  const showLatest = (scanned: boolean) => {
    setView({ kind: "done", scanned });
    startRefresh(() => router.refresh());
  };

  const run = async () => {
    active.current?.abort();
    const { signal } = (active.current = new AbortController());
    setView({ kind: "asking" });
    const started = await startScan(id, { again: true });
    if (signal.aborted) return;
    if (started.kind === "limited" || started.kind === "failed") return setView(started);
    if (started.kind === "ready") {
      // For an older result, somebody else may have had it rescanned meanwhile.
      return outdated ? showLatest(false) : setView({ kind: "current" });
    }
    setView({ kind: "scanning" });
    const deadline = Date.now() + MAX_WAIT_MS;
    while (Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, POLL_MS));
      if (signal.aborted) return;
      // No answer, or a server that is restarting: keep following the same scan.
      const state = await scanState(id, signal, started.attemptId).catch(() => null);
      if (signal.aborted) return;
      if (state?.kind === "failed") return setView({ kind: "failed", message: state.message });
      if (state?.kind === "unknown") return setView({ kind: "failed", message: "Please try again." });
      if (state?.kind === "completed") return showLatest(true);
    }
    setView({ kind: "failed", message: DOWN });
  };

  const busy = view.kind === "asking" || view.kind === "scanning" || refreshing;
  const wait = view.kind === "limited" && view.retryAfterSeconds ? Math.ceil(view.retryAfterSeconds / 60) : 1;
  const [title, text] =
    view.kind === "asking" || (refreshing && view.kind === "done" && !view.scanned) ? ["Checking the store", "One moment."]
    : view.kind === "scanning" || refreshing ? ["Scanning again", "You see the previous result until it’s done."]
    : view.kind === "current" ? ["No newer version found", "This result stays as it is."]
    : view.kind === "done" ? (outdated ? ["No new result yet", "Please try again later."] : ["New result", "We just scanned it again."])
    : view.kind === "limited" && view.today ? ["No scans left today", view.signIn ? "Sign in for more, or come back tomorrow." : "Come back tomorrow for more."]
    : view.kind === "limited" ? ["Too many tries at once", `Try again in ${wait === 1 ? "a minute" : `${wait} minutes`}.`]
    : view.kind === "failed" ? ["The rescan didn’t finish", view.message]
    : outdated === "older" ? ["Older result", "Our checks have changed since this scan."]
    : outdated ? ["Incomplete result", "Part of this scan failed."]
    : ["Has it been updated?", "We’ll scan it again if the store has a newer version."];
  const signIn = view.kind === "limited" && view.today && view.signIn;
  const button = busy || !(view.kind === "current" || (view.kind === "done" && !outdated) || (view.kind === "limited" && view.today));

  return (
    <div className={s.bar} data-state={refreshing ? "scanning" : view.kind}>
      <p className={s.text} role="status">
        <strong>{title}</strong> <span>{text}</span>
      </p>
      {signIn && (
        <a className={s.action} href={`/auth/sign-in?next=${encodeURIComponent(`/scan/results/${id}`)}`}>Sign in</a>
      )}
      {button && (
        <button type="button" className={s.action} data-main={outdated ? "" : undefined} onClick={() => void run()} disabled={busy}>
          <svg viewBox="0 0 24 24" width="17" height="17" aria-hidden="true" focusable="false">
            <path d="M19.5 12a7.5 7.5 0 1 1-2.2-5.3L19.5 9M19.5 4.5V9H15" />
          </svg>
          {busy ? "Rescanning" : view.kind === "idle" ? "Rescan" : "Try again"}
        </button>
      )}
    </div>
  );
}
