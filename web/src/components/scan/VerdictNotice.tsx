"use client";

import { useState, useSyncExternalStore } from "react";
import { Icon } from "@/components/report/Icons";
import { VERDICT_BANNER, VERDICTS_HREF } from "@/content/verdict-notice";
import s from "./VerdictNotice.module.css";

const KEY = "es-verdict-notice";

const isClosed = () => {
  try {
    return window.localStorage.getItem(KEY) === "closed";
  } catch {
    return false;
  }
};
const subscribe = () => () => {};

/** Runs while the page is being read, so a visitor who closed the banner never sees it flash. */
const HIDE_IF_CLOSED = `try{if(localStorage.getItem("${KEY}")==="closed")document.currentScript.previousElementSibling.hidden=true}catch(e){}`;

/**
 * A thin banner on the scan and report pages while verdicts are being
 * improved. Closing it is remembered in this browser. How to retire it:
 * src/content/verdict-notice.ts.
 */
export function VerdictNotice() {
  const stored = useSyncExternalStore(subscribe, isClosed, () => false);
  const [dismissed, setDismissed] = useState(false);
  if (!VERDICT_BANNER.show || stored || dismissed) return null;

  const close = () => {
    try {
      window.localStorage.setItem(KEY, "closed");
    } catch {
      // Storage is blocked: the banner stays closed on this page only.
    }
    setDismissed(true);
    // The button that had focus is gone, so keyboard users continue from the page's content.
    document.getElementById("main")?.focus({ preventScroll: true });
  };

  return (
    <>
      <aside className={s.notice} aria-label="About our verdicts" suppressHydrationWarning>
        <div className={s.inner}>
          <p>
            {VERDICT_BANNER.text} <a href={VERDICTS_HREF}>{VERDICT_BANNER.link}</a>
          </p>
          <button type="button" className={s.close} onClick={close} aria-label="Close this notice">
            <Icon name="close" size={16} />
          </button>
        </div>
      </aside>
      <script dangerouslySetInnerHTML={{ __html: HIDE_IF_CLOSED }} />
    </>
  );
}
