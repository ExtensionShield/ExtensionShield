import type { Tone } from "./examples";
import s from "./VerdictPanel.module.css";

const MARK = { allow: "m27 33 4.5 4.5L39.5 29", review: "M33 27v8M33 40v.2", block: "m28.5 28.5 9 9m0-9-9 9" } as const;

/**
 * A verdict as the homepage shows it: the ringed shield and the word on a tint.
 * Inside a picture that plays (data-reveal) it stays grey until --verdict-at.
 */
export function VerdictPanel({ tone, label }: { tone: Tone; label: string }) {
  return (
    <div className={s.panel} data-tone={tone}>
      <span className={s.wait} aria-hidden="true" />
      <svg viewBox="0 0 66 66" aria-hidden="true">
        <circle cx="33" cy="33" r="29" strokeWidth="4" strokeDasharray="52.7 8" transform="rotate(-86 33 33)" />
        <path d="M33 19l12 4v9c0 8-5 13-12 16-7-3-12-8-12-16v-9z" strokeWidth="2.4" />
        <path d={MARK[tone]} strokeWidth="3" />
      </svg>
      <p className={s.word}>{label}</p>
    </div>
  );
}
