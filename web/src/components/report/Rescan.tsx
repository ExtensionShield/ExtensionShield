"use client";

import { useRef, useState } from "react";
import { useRouter } from "next/navigation";

/**
 * Rescan buttons, as on the current site:
 * - "coverage": the saved code coverage was recorded by an older inventory.
 *   Asks for a coverage refresh, follows that attempt and reloads the report.
 * - "partial": the scan failed part way. Asks for a fresh scan; the report
 *   updates when it completes.
 */
const POLL_MS = 2500;
const MAX_WAIT_MS = 10 * 60 * 1000;

type Phase = "idle" | "starting" | "running" | "started";

async function trigger(id: string, flag: "refresh_coverage" | "history_refresh") {
  const res = await fetch("/api/scan/trigger", {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json" },
    body: JSON.stringify({ url: `https://chromewebstore.google.com/detail/_/${id}`, [flag]: true }),
  });
  const body = (await res.json().catch(() => null)) as { already_scanned?: unknown; attempt_id?: unknown; detail?: unknown } | null;
  if (!res.ok) throw new Error(typeof body?.detail === "string" ? body.detail : "Could not rescan the extension.");
  return body ?? {};
}

export function Rescan({ id, mode, className }: { id: string; mode: "coverage" | "partial"; className?: string }) {
  const router = useRouter();
  const active = useRef(false);
  const [phase, setPhase] = useState<Phase>("idle");
  const [error, setError] = useState("");

  const run = async () => {
    if (active.current) return;
    active.current = true;
    setError("");
    setPhase("starting");
    try {
      if (mode === "partial") {
        await trigger(id, "history_refresh");
        setPhase("started");
        return;
      }
      const result = await trigger(id, "refresh_coverage");
      if (!result.already_scanned) {
        if (typeof result.attempt_id !== "string") throw new Error("The server did not return a rescan attempt.");
        setPhase("running");
        const deadline = Date.now() + MAX_WAIT_MS;
        for (;;) {
          const res = await fetch(`/api/scan/status/${id}?attempt_id=${encodeURIComponent(result.attempt_id)}`, { cache: "no-store" });
          // The API may be restarting: keep following the same attempt.
          if (res.status >= 400 && res.status < 500) throw new Error("Could not check rescan status.");
          const body = (await res.json().catch(() => null)) as { status?: unknown; error?: unknown } | null;
          if (body?.status === "completed") break;
          if (body?.status === "failed") throw new Error(typeof body.error === "string" ? body.error : "The rescan failed.");
          if (Date.now() >= deadline) throw new Error("The rescan is taking longer than expected. Check again later.");
          await new Promise((resolve) => setTimeout(resolve, POLL_MS));
        }
      }
      router.refresh();
      setPhase("idle");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not rescan the extension.");
      setPhase("idle");
    } finally {
      active.current = false;
    }
  };

  const status =
    mode === "partial"
      ? phase === "started"
        ? "Rescan started — this report will update once the fresh scan completes. Check back in a minute."
        : null
      : phase === "running"
        ? "Rescan in progress. This is the previous report."
        : phase === "starting"
          ? "Requesting a rescan."
          : "Rescan needed to check code with the current inventory.";

  return (
    <div className={className}>
      {status && <p role="status">{status}</p>}
      {error && <p role="alert">{error}</p>}
      {phase !== "started" && (
        <button type="button" className="button" onClick={() => void run()} disabled={phase !== "idle"}>
          {phase === "idle" ? "Rescan now" : "Rescanning…"}
        </button>
      )}
    </div>
  );
}
