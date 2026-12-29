import { EXTENSION_LISTING } from "@/lib/site";
import s from "./HeroActions.module.css";

/**
 * The two ways in, as icons: scan an extension, or add ours to Chrome. The
 * names show when the page opens, then fold away until an icon is hovered or
 * focused. Touch screens and reduced motion keep the names showing.
 */
export function HeroActions() {
  return (
    <div className={s.dock}>
      <a className={`${s.action} ${s.scan}`} href="/scan">
        <span className={s.icon}>
          <svg aria-hidden="true" viewBox="0 0 24 24" width="28" height="28" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
            <path d="M4 8.5V6a2 2 0 0 1 2-2h2.5M15.5 4H18a2 2 0 0 1 2 2v2.5M20 15.5V18a2 2 0 0 1-2 2h-2.5M8.5 20H6a2 2 0 0 1-2-2v-2.5" />
            <path className={s.line} d="M7.5 12h9" />
          </svg>
        </span>
        <span className={s.name}><span>Scan now</span></span>
      </a>
      <a className={`${s.action} ${s.add}`} href={EXTENSION_LISTING.url} rel="noopener noreferrer">
        <span className={s.icon}>
          {/* eslint-disable-next-line @next/next/no-img-element -- a small static SVG */}
          <img src="/_web/extension-shield-logo.svg" alt="" width={34} height={34} />
          <svg aria-hidden="true" className={s.plus} viewBox="0 0 12 12" width="17" height="17" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round">
            <path d="M6 3v6M3 6h6" />
          </svg>
        </span>
        <span className={s.name}><span>Add extension</span></span>
      </a>
    </div>
  );
}
