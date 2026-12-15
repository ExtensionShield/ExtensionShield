"use client";

import { useEffect, useId, useRef, useState } from "react";
import { usePathname } from "next/navigation";
import { browserClient } from "@/auth/browser";
import { GITHUB_URL } from "@/lib/site";
import { isLive } from "../../edge/routes.config";
import { GitHubMark, StarOutline } from "./BrandIcons";
import styles from "./SiteShell.module.css";

/**
 * The header's navigation, item for item as on the current site
 * (frontend/src/nav/navigation.js): Scan and Research menus, Open Source,
 * About, GitHub and Sign In. Scan history is left out, as there: signed-out
 * visitors do not see it.
 * Menus are disclosure buttons, not ARIA menus: Tab moves through the links,
 * Escape closes and returns focus to the button, and a click outside closes.
 * Below 900px everything moves into one "Menu" panel.
 */
type Link = { icon: string; label: string; description: string; href: string; signIn?: boolean };
type Item = { label: string; href: string } | { label: string; links: Link[] };

const NAV: Item[] = [
  {
    label: "Scan",
    links: [
      { icon: "🔍", label: "Scan an extension", description: "Check any Chrome extension by URL", href: "/scan" },
      { icon: "📦", label: "Inspect a CRX or ZIP", description: "Open a local archive and inspect its files", href: "/scan/upload", signIn: true },
    ],
  },
  {
    label: "Research",
    links: [
      { icon: "🔬", label: "Findings", description: "Original research from our scan corpus", href: "/research" },
      { icon: "📋", label: "Case Studies", description: "Real-world analysis", href: "/research/case-studies" },
      { icon: "⚙️", label: "How We Decide", description: "How a verdict is decided", href: "/research/methodology" },
      { icon: "📰", label: "Guides", description: "Extension security reference", href: "/guides" },
    ],
  },
  { label: "Open Source", href: "/open-source" },
  { label: "About", href: "/about" },
];

/**
 * Until sign-in moves here, it is the current site's modal; `?signin` opens it
 * on load (frontend/src/hooks/useSignInDeepLink.js) on /scan/history, which
 * stays on the current site until then. Afterwards it is /auth/sign-in,
 * returning to the page the visitor was on.
 */
const AUTH_HERE = isLive("auth");
const signInHref = (pathname: string) =>
  AUTH_HERE ? `/auth/sign-in?next=${encodeURIComponent(pathname)}` : "/scan/history?signin";

const isCurrent = (pathname: string, href: string) => pathname === href || pathname.startsWith(`${href}/`);

function Dropdown({ label, links, pathname }: { label: string; links: Link[]; pathname: string }) {
  const id = useId();
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLLIElement>(null);
  const button = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!open) return;
    const onPointer = (e: PointerEvent) => {
      if (!root.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("pointerdown", onPointer);
    return () => document.removeEventListener("pointerdown", onPointer);
  }, [open]);

  return (
    <li
      ref={root}
      className={styles.menu}
      onKeyDown={(e) => {
        if (e.key === "Escape" && open) {
          // Closes this menu only, not the mobile panel around it.
          e.stopPropagation();
          setOpen(false);
          button.current?.focus();
        }
      }}
      onBlur={(e) => {
        if (!root.current?.contains(e.relatedTarget as Node | null)) setOpen(false);
      }}
    >
      <button
        ref={button}
        type="button"
        className={styles.menuButton}
        aria-expanded={open}
        aria-controls={id}
        data-current={links.some((l) => isCurrent(pathname, l.href)) || undefined}
        onClick={() => setOpen((o) => !o)}
      >
        {label}
        <svg viewBox="0 0 12 12" aria-hidden="true"><path d="m3 4.5 3 3 3-3" /></svg>
      </button>
      <ul id={id} className={styles.menuPanel} hidden={!open}>
        {links.map((l) => (
          <li key={l.href}>
            <a href={l.href} aria-current={pathname === l.href ? "page" : undefined}>
              <span className={styles.menuIcon} aria-hidden="true">{l.icon}</span>
              <span className={styles.menuLabel}>
                {l.label}
                {l.signIn && <span className={styles.menuBadge}>Sign in</span>}
              </span>
              <span className={styles.menuNote}>{l.description}</span>
            </a>
          </li>
        ))}
      </ul>
    </li>
  );
}

function GitHubLink({ stars }: { stars: number | null }) {
  return (
    <a
      className={styles.github}
      href={GITHUB_URL}
      aria-label={stars === null ? "ExtensionShield on GitHub" : `ExtensionShield on GitHub, ${stars} stars`}
    >
      <GitHubMark />
      {stars !== null && (
        <span className={styles.stars} aria-hidden="true">
          <StarOutline />
          {stars}
        </span>
      )}
    </a>
  );
}

/** Whether this browser holds a session, once sign-in lives here; read locally, no request. */
function useSignedIn(): boolean {
  const [signedIn, setSignedIn] = useState(false);
  useEffect(() => {
    if (!AUTH_HERE) return;
    const supabase = browserClient();
    if (!supabase) return;
    let live = true;
    supabase.auth.getSession().then(({ data }) => live && setSignedIn(Boolean(data.session)), () => undefined);
    return () => {
      live = false;
    };
  }, []);
  return signedIn;
}

export function HeaderNav({ stars }: { stars: number | null }) {
  const pathname = usePathname() ?? "/";
  const signedIn = useSignedIn();
  const panelId = useId();
  const [menuOpen, setMenuOpen] = useState(false);
  const toggle = useRef<HTMLButtonElement>(null);

  // A page change closes the mobile menu.
  const [shownFor, setShownFor] = useState(pathname);
  if (shownFor !== pathname) {
    setShownFor(pathname);
    setMenuOpen(false);
  }

  return (
    <>
      <button
        ref={toggle}
        type="button"
        className={styles.menuToggle}
        aria-expanded={menuOpen}
        aria-controls={panelId}
        onClick={() => setMenuOpen((o) => !o)}
      >
        <svg viewBox="0 0 20 20" aria-hidden="true">
          {menuOpen ? <path d="m5 5 10 10M15 5 5 15" /> : <path d="M3 6h14M3 10h14M3 14h14" />}
        </svg>
        Menu
      </button>
      <div
        id={panelId}
        className={styles.navPanel}
        data-open={menuOpen || undefined}
        onKeyDown={(e) => {
          if (e.key === "Escape" && menuOpen) {
            setMenuOpen(false);
            toggle.current?.focus();
          }
        }}
      >
        <nav aria-label="Primary">
          <ul className={styles.primaryNav}>
            {NAV.map((item) =>
              "links" in item ? (
                <Dropdown key={item.label} label={item.label} links={item.links} pathname={pathname} />
              ) : (
                <li key={item.href}>
                  <a className={styles.navLink} href={item.href} aria-current={isCurrent(pathname, item.href) ? "page" : undefined}>
                    {item.label}
                  </a>
                </li>
              ),
            )}
          </ul>
        </nav>
        <div className={styles.actions}>
          <GitHubLink stars={stars} />
          {signedIn ? (
            <a className={styles.signIn} href="/scan/history">Scan history</a>
          ) : (
            <a className={styles.signIn} href={signInHref(pathname)}>Sign In</a>
          )}
        </div>
      </div>
    </>
  );
}
