"use client";

import { useEffect } from "react";
import { rescanForHistory } from "@/scan/client";

const DONE_KEY = "es:history-rescans";
const MAX = 8;
const CONCURRENCY = 2;

/**
 * Starts re-runs for history rows whose report can no longer be shown, as the
 * current site does: at most eight a visit, two at a time, and each extension
 * once a browser session, so reloading the page cannot start a storm.
 */
export function RescanPending({ ids }: { ids: string[] }) {
  const key = ids.join(",");
  useEffect(() => {
    let done: string[] = [];
    try {
      done = JSON.parse(window.sessionStorage.getItem(DONE_KEY) ?? "[]");
    } catch {
      done = [];
    }
    const queue = key.split(",").filter((id) => id && !done.includes(id)).slice(0, MAX);
    if (!queue.length) return;
    let cancelled = false;
    const worker = async () => {
      while (!cancelled && queue.length) {
        const id = queue.shift()!;
        done.push(id);
        try {
          window.sessionStorage.setItem(DONE_KEY, JSON.stringify(done));
        } catch {
          // Storage blocked: still capped per visit.
        }
        await rescanForHistory(id).catch(() => undefined);
      }
    };
    for (let i = 0; i < Math.min(CONCURRENCY, queue.length); i++) void worker();
    return () => {
      cancelled = true;
    };
  }, [key]);
  return null;
}
