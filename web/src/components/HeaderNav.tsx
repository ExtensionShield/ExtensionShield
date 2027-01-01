"use client";

import { useEffect, useId, useRef, useState, type CSSProperties } from "react";
import { usePathname } from "next/navigation";
import { browserClient } from "@/auth/browser";
import { profileOf, type Profile } from "@/auth/profile";
import { GITHUB_URL } from "@/lib/site";
import { isLive } from "../../edge/routes.config";
import { UserMenu } from "./account/UserMenu";
import { GitHubMark } from "./BrandIcons";
import { PageArt } from "./PageArt";
import { Icon } from "./report/Icons";
import { linksOf, menuOf, MENUS, type Menu, type MenuLink } from "./siteMenu";
import styles from "./SiteShell.module.css";
import { useDisclosureGroup } from "./useDisclosure";

/**
 * The header's navigation: the menus of siteMenu.ts, GitHub, and a round
 * Sign in button. Signed in, the account menu takes that button's place and
 * holds scan history, settings and Log out.
 * Menus are disclosure buttons, not ARIA menus: Tab moves through the links,
 * Escape closes and returns focus to the button, and a click outside closes.
 * At 960px and below everything moves into the panel of one menu button.
 */

/**
 * Until sign-in moves here, it is the current site's modal; `?signin` opens it
 * on load (frontend/src/hooks/useSignInDeepLink.js) on /scan/history, which
 * stays on the current site until then. Afterwards it is /auth/sign-in,
 * returning to the page the visitor was on.
 */
const AUTH_HERE = isLive("auth");
const signInHref = (pathname: string) =>
  AUTH_HERE ? `/auth/sign-in?next=${encodeURIComponent(pathname)}` : "/scan/history?signin";

type ItemProps = { link: MenuLink; pathname: string; signedIn: boolean; start: boolean };

function MenuItem({ link, pathname, signedIn, start }: ItemProps) {
  return (
    <li data-start={start || undefined}>
      <a className={styles.menuLink} href={link.href} aria-current={pathname === link.href ? "page" : undefined}>
        <Icon name={link.icon} size={20} className={styles.menuIcon} />
        <span className={styles.menuLabel}>
          {link.label}
          {link.signIn && !signedIn && <span className={styles.menuBadge}>Sign in</span>}
        </span>
        <span className={styles.menuNote}>{link.note}</span>
      </a>
    </li>
  );
}

/**
 * An open menu: on wide screens the "Start here" tile and a column for each
 * group; in the phone panel only the groups, with the tile's link among them.
 */
function MenuPanel({ menu, pathname, signedIn, ...panel }: { menu: Menu; pathname: string; signedIn: boolean; id: string; hidden: boolean }) {
  const start = linksOf(menu).find((l) => l.href === menu.start)!;
  const onlyStart = (links: MenuLink[]) => links.every((l) => l === start);
  const columns = menu.groups.filter((g) => !onlyStart(g.links)).length;
  return (
    <div {...panel} className={styles.menuPanel} style={{ "--columns": columns } as CSSProperties}>
      <a className={styles.tile} href={start.href} aria-current={pathname === start.href ? "page" : undefined}>
        <span className={styles.groupLabel}>Start here</span>
        <span className={styles.tileLabel}>{start.label}</span>
        <span className={styles.menuNote}>{start.note}</span>
        <PageArt className={styles.tileIcons} icons={[menu.around[0], start.icon, menu.around[1]]} />
      </a>
      {menu.groups.map((g, i) => (
        <div key={g.label} className={styles.menuGroup} data-start={onlyStart(g.links) || undefined}>
          <p id={`${panel.id}-${i}`} className={styles.groupLabel}>{g.label}</p>
          <ul aria-labelledby={`${panel.id}-${i}`}>
            {g.links.map((l) => (
              <MenuItem key={l.href} link={l} pathname={pathname} signedIn={signedIn} start={l === start} />
            ))}
          </ul>
        </div>
      ))}
    </div>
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
      {stars !== null && <span aria-hidden="true">{stars}</span>}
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
  const navPanel = useRef<HTMLDivElement>(null);
  const { open, rootProps, buttonProps, panelProps } = useDisclosureGroup<HTMLUListElement>();
  const current = menuOf(pathname);

  // In the phone panel, opening a menu closes the one above it, which can move
  // the pressed button out of view.
  useEffect(() => {
    const panel = navPanel.current;
    const button = open === null ? null : panel?.querySelector<HTMLElement>('button[aria-expanded="true"]');
    if (panel && button && button.offsetTop < panel.scrollTop) panel.scrollTop = button.offsetTop;
  }, [open]);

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
        aria-label="Menu"
        onClick={() => setMenuOpen((o) => !o)}
      >
        <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M3 7h18" /><path d="M3 12h18" /><path d="M3 17h18" /></svg>
      </button>
      <div
        ref={navPanel}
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
          <ul {...rootProps} className={styles.primaryNav}>
            {MENUS.map((m) => (
              <li key={m.label}>
                <button {...buttonProps(m.label)} className={styles.menuButton} data-current={m === current || undefined}>
                  {m.label}
                  <svg viewBox="0 0 12 12" aria-hidden="true"><path d="m3 4.5 3 3 3-3" /></svg>
                </button>
                <MenuPanel {...panelProps(m.label)} menu={m} pathname={pathname} signedIn={profile !== null} />
              </li>
            ))}
          </ul>
        </nav>
        <div className={styles.actions}>
          <GitHubLink stars={stars} />
          {!profile && (
            <a className={styles.signIn} href={signInHref(pathname)} title="Sign in">
              <svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8Zm0 2c-2.7 0-8 1.3-8 4v2h16v-2c0-2.7-5.3-4-8-4Z" /></svg>
              <span>Sign in</span>
            </a>
          )}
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
