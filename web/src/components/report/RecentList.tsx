"use client";

import { useEffect, useState } from "react";
import { ExtensionIcon } from "./ExtensionIcon";
import s from "./ReportAside.module.css";

export interface RecentItem {
  id: string;
  name: string;
}

const SHOWN = 4;
const EVERY = 60_000;

/** The list as the page was made, then asked for again every minute and when the reader comes back to the tab. */
export function RecentList({ id, rows: first }: { id: string; rows: RecentItem[] }) {
  const [rows, setRows] = useState(first);

  useEffect(() => {
    const stop = new AbortController();
    let last = Date.now();
    const refresh = async () => {
      if (document.hidden || Date.now() - last < EVERY / 2) return;
      last = Date.now();
      try {
        const res = await fetch("/_web/recent", { signal: stop.signal });
        const next = res.ok ? ((await res.json()) as RecentItem[]) : [];
        if (next.length) setRows(next);
      } catch {
        // Keep the list that is there.
      }
    };
    const timer = setInterval(refresh, EVERY);
    document.addEventListener("visibilitychange", refresh);
    return () => {
      stop.abort();
      clearInterval(timer);
      document.removeEventListener("visibilitychange", refresh);
    };
  }, []);

  return (
    <ul className={s.recent}>
      {rows.filter((x) => x.id !== id).slice(0, SHOWN).map((x) => (
        <li key={x.id}>
          <a href={`/scan/results/${x.id}`}>
            <ExtensionIcon src={`/api/scan/icon/${x.id}`} className={s.icon} />
            <span>{x.name}</span>
          </a>
        </li>
      ))}
    </ul>
  );
}
