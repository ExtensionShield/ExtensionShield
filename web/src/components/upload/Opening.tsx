"use client";

import { useEffect, useRef, useState, type CSSProperties } from "react";
import { ScanCorners } from "@/components/scan/ScanFrame";
import { fileExtension } from "@/upload/archive";
import s from "./Opening.module.css";

/** The files that fly; in a larger build the rest is simply there. */
const MOST = 16;
/** When the first file leaves the archive, how far apart they go, and how long each one is on its way, in ms. */
const OUT = 450;
const APART = 28;
const FLIGHT = 1500;

const LABEL: Record<string, string> = { json: "{ }", woff: "Aa", woff2: "Aa", ttf: "Aa", jpeg: "JPG" };
const label = (path: string) => LABEL[fileExtension(path)] ?? (fileExtension(path).slice(0, 4).toUpperCase() || "–");

type Flyer = { path: string; style: CSSProperties };

/**
 * An archive being opened, over the file viewer: the zip slides down, its files
 * come out in a loose cloud and each one lands on its own row of the list. It
 * waits until the archive is read and the viewer is on screen, plays once and
 * calls onDone. A picture only: hidden from screen readers.
 */
export function Opening({ name, ours, ready, onDone }: { name: string; /** Our own extension: the shield is the zip's pull. */ ours: boolean; ready: boolean; onDone: () => void }) {
  const root = useRef<HTMLDivElement>(null);
  const pack = useRef<HTMLDivElement>(null);
  const done = useRef(onDone);
  const [flyers, setFlyers] = useState<Flyer[] | null>(null);

  useEffect(() => {
    done.current = onDone;
  });

  useEffect(() => {
    const el = root.current;
    const viewer = el?.parentElement;
    if (!ready || !el || !viewer) return;
    if (matchMedia("(prefers-reduced-motion: reduce)").matches) {
      done.current();
      return;
    }
    let timer: ReturnType<typeof setTimeout> | undefined;
    const play = () => {
      const area = el.getBoundingClientRect();
      const from = pack.current!.getBoundingClientRect();
      const x0 = from.left + from.width / 2 - area.left;
      const y0 = from.top + from.height / 2 - area.top;
      const list = viewer.querySelector("[data-tree]")!.getBoundingClientRect();
      const wide = Math.min(area.width * 0.4, 330);
      const rows = [...viewer.querySelectorAll<HTMLElement>("[data-tree] button")];
      const flying = Math.min(MOST, rows.filter((r) => r.dataset.file && r.getBoundingClientRect().bottom <= list.bottom + 4).length);
      const next: Flyer[] = [];
      for (const row of rows) {
        const at = row.getBoundingClientRect();
        const path = row.dataset.file;
        const i = next.length;
        // A folder arrives with the first of its files.
        row.style.setProperty("--land", `${OUT + Math.min(i, MOST) * APART + FLIGHT - 160}ms`);
        if (!path || i >= MOST || at.bottom > list.bottom + 4) continue;
        // Evenly around the archive, every other one closer in.
        const turn = ((i + 0.5) / flying) * Math.PI * 2 - Math.PI / 2;
        const reach = i % 2 ? 0.58 : 1;
        next.push({
          path,
          style: {
            "--x0": `${x0}px`,
            "--y0": `${y0}px`,
            "--x1": `${x0 + Math.cos(turn) * wide * reach}px`,
            "--y1": `${y0 + Math.sin(turn) * 145 * reach}px`,
            "--x2": `${at.left - area.left + 34}px`,
            "--y2": `${at.top + at.height / 2 - area.top}px`,
            "--turn": `${((i * 37) % 30) - 15}deg`,
            animationDelay: `${OUT + i * APART}ms`,
          } as CSSProperties,
        });
      }
      viewer.setAttribute("data-landing", "");
      setFlyers(next);
      timer = setTimeout(() => {
        viewer.removeAttribute("data-landing");
        done.current();
      }, OUT + next.length * APART + FLIGHT + 260);
    };
    const seen = new IntersectionObserver(([entry]) => {
      if (!entry?.isIntersecting) return;
      seen.disconnect();
      timer = setTimeout(play, 500);
    }, { threshold: 0.3 });
    seen.observe(el);
    return () => {
      seen.disconnect();
      clearTimeout(timer);
      viewer.removeAttribute("data-landing");
    };
  }, [ready]);

  return (
    <div ref={root} className={s.opening} data-open={flyers ? "" : undefined} aria-hidden="true">
      <span className={s.ground} />
      <div className={s.pack}>
        <div ref={pack} className={s.archive}>
          <svg viewBox="0 0 120 144" aria-hidden="true">
            <g className={s.left}>
              <path d="M60 4H20A14 14 0 0 0 6 18v108a14 14 0 0 0 14 14h40z" />
              <path className={s.teeth} d="M57 10v126" />
            </g>
            <g className={s.right}>
              <path d="M60 4h40a14 14 0 0 1 14 14v108a14 14 0 0 1-14 14H60z" />
              <path className={s.teeth} d="M63 14.5v122" />
            </g>
            <g className={s.pull}>
              {ours ? (
                <>
                  <path d="M60 14 80 22v18q0 17-20 31-20-14-20-31V22z" />
                  <path className={s.tick} d="m52 41 6 6 11-12" />
                </>
              ) : (
                <rect x="51" y="20" width="18" height="36" rx="9" />
              )}
            </g>
          </svg>
          <ScanCorners />
        </div>
        <span className={s.name}>{name}</span>
      </div>
      {flyers?.map((f) => <span key={f.path} className={s.file} style={f.style}>{label(f.path)}</span>)}
    </div>
  );
}
