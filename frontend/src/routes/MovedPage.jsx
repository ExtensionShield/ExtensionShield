import React, { useEffect } from "react";
import { useLocation } from "react-router-dom";

const PUBLIC_SITE = "https://extensionshield.com";

/**
 * Stands in for pages that moved to the Next.js site (web/). In production
 * the edge Worker sends those addresses to Next.js, so this app only reaches
 * them through its own links, and then the browser loads the address for
 * real. A first load landing here means nothing in front routes the address
 * (a local run, or the backend's own hostname), so it links out instead of
 * reloading, which could loop.
 */
export default function MovedPage() {
  const { key, pathname, search, hash } = useLocation();
  const target = `${pathname}${search}${hash}`;
  const followedALink = key !== "default";

  useEffect(() => {
    if (!followedALink) return;
    // Clear the router's state from this history entry first: a reload keeps
    // it, and the reloaded page would then take itself for a followed link
    // and reload again. reload() (not assign) also loads addresses with a
    // #fragment, and adds no history entry.
    window.history.replaceState(null, "", target);
    window.location.reload();
  }, [followedALink, target]);

  if (followedALink) return null;
  return (
    <main className="moved-page" style={{ maxWidth: 560, margin: "96px auto", padding: "0 24px" }}>
      <h1>This page has moved</h1>
      <p>
        It is now served by the new site:{" "}
        <a href={`${PUBLIC_SITE}${target}`}>{`extensionshield.com${pathname}`}</a>
      </p>
    </main>
  );
}
