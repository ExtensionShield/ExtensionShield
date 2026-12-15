"use client";

import { useEffect } from "react";
import s from "./Report.module.css";

/**
 * Summary or full report. Two radio inputs: the page restyles with :has(), so
 * the switch works without script. The script only opens the full report when
 * a link or the address points into it (#key-findings, #full-report, ...).
 */
export function ReportViewSwitch() {
  useEffect(() => {
    const openFor = (hash: string) => {
      const id = decodeURIComponent(hash.replace(/^#/, ""));
      const target = id ? document.getElementById(id) : null;
      if (!target?.closest("[data-report-view='full']")) return;
      const full = document.querySelector<HTMLInputElement>("input[name='report-view'][value='full']");
      if (full && !full.checked) full.checked = true;
    };
    const onClick = (e: MouseEvent) => {
      const link = (e.target as Element | null)?.closest?.("a[href^='#']");
      if (link) openFor(link.getAttribute("href") ?? "");
    };
    const onHash = () => openFor(location.hash);
    if (location.hash) {
      openFor(location.hash);
      document.getElementById(decodeURIComponent(location.hash.slice(1)))?.scrollIntoView();
    }
    document.addEventListener("click", onClick, true);
    window.addEventListener("hashchange", onHash);
    return () => {
      document.removeEventListener("click", onClick, true);
      window.removeEventListener("hashchange", onHash);
    };
  }, []);

  return (
    <fieldset className={s.viewSwitch}>
      <legend className={s.srOnly}>Report view</legend>
      <label>
        <input type="radio" name="report-view" value="summary" defaultChecked />
        Summary
      </label>
      <label>
        <input type="radio" name="report-view" value="full" />
        Full report
      </label>
    </fieldset>
  );
}
