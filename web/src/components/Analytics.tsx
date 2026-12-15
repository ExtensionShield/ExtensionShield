"use client";

import { usePathname } from "next/navigation";
import { useEffect } from "react";
import { analyticsEnabled, GOOGLE_ADS_ID, GTM_ID, PAGEVIEW_ENDPOINT } from "@/lib/analytics";
import { isStrictPath } from "@/lib/csp";

declare global {
  interface Window {
    dataLayer?: unknown[];
    gtag?: (...args: unknown[]) => void;
  }
}

function loadGoogleTags() {
  if (document.getElementById("es-gtm")) return;
  const dataLayer = (window.dataLayer = window.dataLayer || []);
  dataLayer.push({ "gtm.start": Date.now(), event: "gtm.js" });
  window.gtag = function gtag() {
    // gtag.js reads the arguments object itself, as in Google's snippet; an array does not work.
    // eslint-disable-next-line prefer-rest-params
    dataLayer.push(arguments);
  };
  window.gtag("js", new Date());
  window.gtag("config", GOOGLE_ADS_ID);
  for (const { id, src } of [
    { id: "es-gtm", src: `https://www.googletagmanager.com/gtm.js?id=${GTM_ID}` },
    { id: "es-gtag", src: `https://www.googletagmanager.com/gtag/js?id=${GOOGLE_ADS_ID}` },
  ]) {
    const script = document.createElement("script");
    script.id = id;
    script.async = true;
    script.src = src;
    document.head.appendChild(script);
  }
}

// One count per page, as on the current site: a repeat within 250 ms is the same view.
let lastPath: string | null = null;
let lastAt = 0;

function countPageview(path: string) {
  const now = Date.now();
  if (path === lastPath && now - lastAt < 250) return;
  lastPath = path;
  lastAt = now;
  fetch(PAGEVIEW_ENDPOINT, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ path }),
    keepalive: true,
  }).catch(() => {});
}

/** Loads the Google tags and counts page views, only on extensionshield.com. Renders nothing. */
export function Analytics() {
  const pathname = usePathname();
  useEffect(() => {
    // No Google tags on the private pages or the sign-in routes: their policy
    // (src/lib/csp.ts) blocks them, and they hold credentials, source and email.
    const path = window.location.pathname;
    if (analyticsEnabled(window.location.hostname) && !isStrictPath(path) && !path.startsWith("/auth/")) loadGoogleTags();
  }, []);
  useEffect(() => {
    if (analyticsEnabled(window.location.hostname)) countPageview(pathname || "/");
  }, [pathname]);
  return null;
}
