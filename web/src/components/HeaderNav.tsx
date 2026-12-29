"use client";

import { useEffect, useId, useRef, useState } from "react";
import { usePathname } from "next/navigation";
import { browserClient } from "@/auth/browser";
import { profileOf, type Profile } from "@/auth/profile";
import { GITHUB_URL } from "@/lib/site";
import { isLive } from "../../edge/routes.config";
import { UserMenu } from "./account/UserMenu";
import { GitHubMark, StarOutline } from "./BrandIcons";
import { Icon, type IconName } from "./report/Icons";
import styles from "./SiteShell.module.css";
import { useDisclosure } from "./useDisclosure";

/**
 * The header's navigation, item for item as on the current site
 * (frontend/src/nav/navigation.js): Scan and Research menus, Open Source,
 * About, GitHub and Sign In. Signed in, the account menu takes Sign In's
 * place and holds scan history, settings and Log out.
 * Menus are disclosure buttons, not ARIA menus: Tab moves through the links,
 * Escape closes and returns focus to the button, and a click outside closes.
 * Below 900px everything moves into one "Menu" panel.
 */
type Link = { icon: IconName; label: string; description: string; href: string; signIn?: boolean };
/** `also`: pages that belong to this item but have their own address. */
type Item = { label: string; href: string; also?: string[] } | { label: string; links: Link[] };

const NAV: Item[] = [
  {
    label: "Scan",
    links: [
      { icon: "search", label: "Scan an extension", description: "Check any Chrome extension by URL", href: "/scan" },
      { icon: "file", label: "Inspect a CRX or ZIP", description: "Open a local archive and inspect its files", href: "/scan/upload", signIn: true },
    ],
  },
  {
    label: "Research",
    links: [
      { icon: "chart", label: "Findings", description: "Original research from our scan corpus", href: "/research" },
      { icon: "scroll", label: "Case Studies", description: "Real-world analysis", href: "/research/case-studies" },
      { icon: "list", label: "How We Decide", description: "How a verdict is decided", href: "/research/methodology" },
      { icon: "book", label: "Guides", description: "Extension security reference", href: "/guides" },
    ],
  },
  { label: "Open Source", href: "/open-source", also: ["/contribute", "/community", "/gsoc"] },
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

function Dropdown({ label, links, pathname, signedIn }: { label: string; links: Link[]; pathname: string; signedIn: boolean }) {
  const { rootProps, buttonProps, panelProps } = useDisclosure<HTMLLIElement>();
  return (
    <li {...rootProps} className={styles.menu}>
      <button
        {...buttonProps}
        className={styles.menuButton}
        data-current={links.some((l) => isCurrent(pathname, l.href)) || undefined}
      >
        {label}
        <svg viewBox="0 0 12 12" aria-hidden="true"><path d="m3 4.5 3 3 3-3" /></svg>
      </button>
      <ul {...panelProps} className={styles.menuPanel}>
        {links.map((l) => (
          <li key={l.href}>
            <a href={l.href} aria-current={pathname === l.href ? "page" : undefined}>
              <span className={styles.menuIcon}><Icon name={l.icon} size={18} /></span>
              <span className={styles.menuLabel}>
                {l.label}
                {l.signIn && !signedIn && <span className={styles.menuBadge}>Sign in</span>}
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

/** The signed-in user's profile, once sign-in lives here; read from this browser's session, no request. */
function useProfile(): Profile | null {
  const [profile, setProfile] = useState<Profile | null>(null);
  useEffect(() => {
    if (!AUTH_HERE) return;
    const supabase = browserClient();
    if (!supabase) return;
    let live = true;
    supabase.auth.getSession().then(
      ({ data }) => {
        if (live) setProfile(data.session ? profileOf(data.session.user) : null);
      },
      () => undefined,
    );
    return () => {
      live = false;
    };
  }, []);
  return profile;
}

export function HeaderNav({ stars }: { stars: number | null }) {
  const pathname = usePathname() ?? "/";
  const profile = useProfile();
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
        <span>Menu</span>
      </button>
      <div
        id={panelId}
        className={styles.navPanel}
        data-open={menuOpen || undefined}
        data-signed-in={profile ? "" : undefined}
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
                <Dropdown key={item.label} label={item.label} links={item.links} pathname={pathname} signedIn={profile !== null} />
              ) : (
                <li key={item.href}>
                  <a className={styles.navLink} href={item.href} aria-current={isCurrent(pathname, item.href) ? "page" : undefined} data-current={item.also?.some((h) => isCurrent(pathname, h)) || undefined}>
                    {item.label}
                  </a>
                </li>
              ),
            )}
          </ul>
        </nav>
        <div className={styles.actions}>
          <GitHubLink stars={stars} />
          {!profile && <a className={styles.signIn} href={signInHref(pathname)}>Sign In</a>}
        </div>
      </div>
      {profile && (
        // Outside the navigation panel, so on small screens it stays beside the Menu button.
        <div className={styles.account} onClickCapture={() => setMenuOpen(false)}>
          <UserMenu profile={profile} pathname={pathname} />
        </div>
      )}
    </>
  );
}
