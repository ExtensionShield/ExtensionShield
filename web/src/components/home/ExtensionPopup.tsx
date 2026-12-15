"use client";

import { useRef } from "react";
import { useReveal } from "./usePlayback";
import s from "./ExtensionBand.module.css";

/** Made-up installed extensions, one per verdict the homepage examples use. */
const ROWS = [
  { name: "Example PDF tool", letter: "P", verdict: "Needs review", tone: "review", width: 84 },
  { name: "Example tab manager", letter: "T", verdict: "Allowed", tone: "allow", width: 58 },
  { name: "Example new tab page", letter: "N", verdict: "Blocked", tone: "block", width: 58 },
  { name: "Example coupon finder", letter: "C", verdict: "Needs review", tone: "review", width: 84 },
] as const;

const ROW_Y = 192;
const ROW_H = 60;
/** The row the illustration switches off. */
const OFF = 2;

/**
 * The ExtensionShield extension's popup, drawn as SVG: a store page behind,
 * the toolbar button, and the list of installed extensions with their
 * verdicts. On first view the popup opens, the rows arrive, and the blocked
 * one is switched off. The finished state is the server HTML.
 */
export function ExtensionPopup() {
  const ref = useRef<SVGSVGElement>(null);
  const stage = useReveal(ref, 0.4);

  return (
    <svg
      ref={ref}
      className={s.popup}
      data-reveal={stage}
      viewBox="0 0 420 460"
      aria-hidden="true"
    >
      <defs>
        <linearGradient id="es-shield" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0" stopColor="#22c55e" />
          <stop offset="1" stopColor="#16a34a" />
        </linearGradient>
      </defs>

      {/* Toolbar */}
      <g className={s.toolbar}>
        <rect x="0.5" y="0.5" width="419" height="44" rx="12" />
        <rect className={s.address} x="12" y="10" width="282" height="24" rx="12" />
        <text className={s.mono} x="28" y="26">chromewebstore.google.com/detail/…</text>
        <path className={s.glyph} d="M323 15h6v-2a3 3 0 1 1 6 0v2h4v6h-2a3 3 0 1 0 0 6h2v6h-14z" />
        <circle className={s.ring} cx="372" cy="22" r="15" />
        <path d="M372 11l8 3.2v6.8c0 5-3.4 8.6-8 10.2-4.6-1.6-8-5.2-8-10.2v-6.8z" fill="url(#es-shield)" />
        <path d="M368.5 21l2.4 2.4 4.6-4.8" fill="none" stroke="#fff" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
      </g>

      {/* Popup */}
      <g className={s.panel}>
        <path className={s.caret} d="M364 53l8-8 8 8z" />
        <rect className={s.sheet} x="56" y="52" width="352" height="396" rx="16" />

        <g className={s.reveal} style={{ "--d": "260ms" } as React.CSSProperties}>
          <path d="M88 70l12 4.8v10.2c0 7.5-5.1 12.9-12 15.3-6.9-2.4-12-7.8-12-15.3v-10.2z" fill="url(#es-shield)" />
          <path d="M82.8 84.5l3.6 3.6 6.8-7.2" fill="none" stroke="#fff" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
          <text className={s.brand} x="110" y="84">ExtensionShield</text>
          <text className={s.muted} x="110" y="100">Your installed extensions</text>

          <rect className={s.field} x="72" y="118" width="320" height="34" rx="9" />
          <circle className={s.glyphLine} cx="91" cy="134" r="5" />
          <path className={s.glyphLine} d="M95 138l4 4" />
          <text className={s.placeholder} x="108" y="139">Paste a store link or name</text>

          <text className={s.label} x="72" y="178">INSTALLED</text>
        </g>

        {ROWS.map((row, i) => {
          const y = ROW_Y + i * ROW_H;
          return (
            <g
              key={row.name}
              className={s.row}
              data-off={i === OFF || undefined}
              style={{ "--d": `${520 + i * 140}ms` } as React.CSSProperties}
            >
              {i > 0 && <path className={s.rule} d={`M72 ${y}H392`} />}
              <g className={s.rowBody}>
                <rect className={s.appIcon} x="72" y={y + 12} width="36" height="36" rx="10" />
                <text className={s.letter} x="90" y={y + 35}>{row.letter}</text>
                <text className={s.name} x="120" y={y + 27}>{row.name}</text>
                <rect className={s.chip} data-tone={row.tone} x="120" y={y + 34} width={row.width} height="18" rx="9" />
                <text className={s.chipText} data-tone={row.tone} x={120 + row.width / 2} y={y + 46.5}>{row.verdict}</text>
              </g>
              <g className={s.toggle} data-off={i === OFF || undefined}>
                <rect className={s.track} x="352" y={y + 20} width="36" height="20" rx="10" />
                <circle className={s.knob} cx="378" cy={y + 30} r="7" />
              </g>
            </g>
          );
        })}

        <g transform={`translate(372 ${ROW_Y + OFF * ROW_H + 26})`}>
          <path className={s.cursor} d="M0 0v15l4-3.6 2.6 6 2.6-1.2-2.6-5.8h5.4z" />
        </g>
      </g>
    </svg>
  );
}
