import Link from "next/link";
import s from "./Pages.module.css";

export const PAGE_SIZE = 10;

/** The page to show from ?page=: a whole number from 1 to the last page; anything else is page 1. */
export function pageNumber(raw: string | string[] | undefined, total: number, size = PAGE_SIZE): number {
  const pages = Math.max(1, Math.ceil(total / size));
  const n = typeof raw === "string" && /^[1-9][0-9]{0,2}$/.test(raw) ? Number(raw) : 1;
  return Math.min(n, pages);
}

const Arrow = ({ back = false }: { back?: boolean }) => (
  <svg viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d={back ? "M8 4 4 8l4 4M12.5 4l-4 4 4 4" : "m8 4 4 4-4 4M3.5 4l4 4-4 4"} />
  </svg>
);

/**
 * Links to the pages of a list: the numbers, then Next. A page is only read
 * when it is opened, so nothing is prefetched and crawlers are not sent on.
 */
export function Pages({ page, pages, href, label, note }: {
  page: number;
  pages: number;
  href: (page: number) => string;
  /** Names the links for screen readers. */
  label: string;
  /** Said after a page's number, such as that it needs an account. */
  note?: (page: number) => string | null;
}) {
  if (pages < 2) return null;
  const link = { prefetch: false, rel: "nofollow" } as const;
  return (
    <nav className={s.pages} aria-label={label}>
      {page > 1 && (
        <Link {...link} href={href(page - 1)} className={s.step}><Arrow back /><span>Previous</span></Link>
      )}
      <ol className={s.numbers}>
        {Array.from({ length: pages }, (_, i) => i + 1).map((n) => (
          <li key={n}>
            {n === page ? (
              <span aria-current="page"><span className="visually-hidden">Page </span>{n}</span>
            ) : (
              <Link {...link} href={href(n)}>
                <span className="visually-hidden">Page </span>{n}
                {note?.(n) && <span className="visually-hidden"> ({note(n)})</span>}
              </Link>
            )}
          </li>
        ))}
      </ol>
      {page < pages && (
        <Link {...link} href={href(page + 1)} className={s.step}><span>Next</span><Arrow /></Link>
      )}
    </nav>
  );
}
