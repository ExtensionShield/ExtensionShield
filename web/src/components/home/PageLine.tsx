"use client";

import { useEffect, useRef, useState, type CSSProperties, type ReactNode } from "react";
import s from "./PageLine.module.css";

/*
 * One line that leads through the page: out of the middle of the hero's edge,
 * down the left margin with a turn-off to each section's label, and into the
 * middle of the footer's edge. Dashed where the reader hasn't been, green where they have,
 * like the links in the "How we check" picture, with a dot at its tip.
 *
 * It follows the scroll position and nothing else, so it moves only while the
 * reader does. It is decoration (aria-hidden) and is measured in the browser:
 * without JavaScript there is no line, and with reduced motion it is drawn in
 * full and stands still. Labels take part through data-stop.
 */

/** Where in the window the tip likes to be, from the top. */
const READING = 0.62;
/** How quickly the tip catches up with the page, in ms. */
const EASE = 120;

type Point = { x: number; y: number };
type Route = { rail: number; from: number; to: number; into: string; out: string; outEnd: number; stops: Point[]; width: number; height: number };

export function PageLine({ children }: { children: ReactNode }) {
  const root = useRef<HTMLDivElement>(null);
  const layer = useRef<HTMLDivElement>(null);
  /** How far the line has come, kept while the sections change height. */
  const tip = useRef<number | null>(null);
  const [route, setRoute] = useState<Route | null>(null);

  useEffect(() => {
    const el = root.current;
    if (!el) return;
    const measure = () => setRoute((old) => {
      const next = plan(el);
      return JSON.stringify(old) === JSON.stringify(next) ? old : next;
    });
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  useEffect(() => {
    const el = root.current;
    const parts = layer.current;
    if (!el || !parts || !route) return;
    const into = parts.querySelector<SVGPathElement>("[data-part=into]")!;
    const rail = parts.querySelector<HTMLElement>("[data-part=rail]")!;
    const out = parts.querySelector<SVGPathElement>("[data-part=out]")!;
    const dot = parts.querySelector<HTMLElement>("[data-part=dot]")!;
    const branches = [...parts.querySelectorAll<HTMLElement>("[data-part=branch]")];
    const labels = [...el.querySelectorAll<HTMLElement>("[data-stop]")];
    const a = into.getTotalLength();
    const b = route.to - route.from;
    const c = out.getTotalLength();
    into.style.strokeDasharray = `${a} ${a + 9}`;
    out.style.strokeDasharray = `${c} ${c + 9}`;

    const draw = (length: number) => {
      const inA = clamp(length, 0, a);
      const inB = clamp(length - a, 0, b);
      const inC = clamp(length - a - b, 0, c);
      into.style.strokeDashoffset = `${a - inA + (inA ? 0 : 4)}`;
      rail.style.transform = `scaleY(${b ? inB / b : 0})`;
      out.style.strokeDashoffset = `${c - inC + (inC ? 0 : 4)}`;
      const at = inC ? out.getPointAtLength(inC) : inB ? { x: route.rail, y: route.from + inB } : into.getPointAtLength(inA);
      dot.style.transform = `translate(${at.x}px, ${at.y}px)`;
      route.stops.forEach((stop, i) => {
        const reached = length >= a && route.from + inB >= stop.y - 1;
        labels[i]?.setAttribute("data-stop", reached ? "on" : "wait");
        branches[i]?.setAttribute("data-on", String(reached));
      });
    };

    if (matchMedia("(prefers-reduced-motion: reduce)").matches) {
      draw(a + b + c);
      return;
    }

    const top = el.getBoundingClientRect().top + scrollY;
    const goal = () => {
      // In a tall window the page ends before the tip gets to the footer: the last screen makes up for it.
      const most = document.documentElement.scrollHeight - innerHeight;
      const short = Math.max(0, route.outEnd + 8 - (most + innerHeight * READING - top));
      const y = scrollY + innerHeight * READING - top + short * clamp(1 - (most - scrollY) / innerHeight, 0, 1);
      const first = Math.max(route.from, 1);
      if (y < first) return a * clamp((y + 110) / (first + 110), 0, 1);
      if (y < route.to) return a + y - route.from;
      return a + b + c * clamp((y - route.to) / (route.outEnd - route.to), 0, 1);
    };

    let length = tip.current ?? goal();
    let frame = 0;
    let before = 0;
    const step = (now: number) => {
      const target = goal();
      length += (target - length) * (1 - Math.exp(-Math.min(now - before, 50) / EASE));
      before = now;
      const near = Math.abs(target - length) < 0.4;
      if (near) length = target;
      tip.current = length;
      draw(length);
      frame = near ? 0 : requestAnimationFrame(step);
    };
    const wake = () => {
      if (frame) return;
      before = performance.now();
      frame = requestAnimationFrame(step);
    };
    draw(length);
    wake();
    addEventListener("scroll", wake, { passive: true });
    addEventListener("resize", wake);
    return () => {
      cancelAnimationFrame(frame);
      removeEventListener("scroll", wake);
      removeEventListener("resize", wake);
    };
  }, [route]);

  return (
    <div ref={root} className={s.root}>
      {children}
      {route && (
        <div ref={layer} className={s.layer} aria-hidden="true">
          <svg className={s.turns} width={route.width} height={route.height} aria-hidden="true">
            <path className={s.track} d={route.into} />
            <path className={s.track} d={route.out} />
            <path data-part="into" d={route.into} />
            <path data-part="out" d={route.out} />
          </svg>
          <span className={s.rail} style={{ left: route.rail, top: route.from, height: route.to - route.from }}><i data-part="rail" /></span>
          {route.stops.map((stop) => (
            <span key={stop.y} className={s.branch} data-part="branch" style={{ left: route.rail, top: stop.y, "--w": `${stop.x - route.rail}px` } as CSSProperties}><i /></span>
          ))}
          <span className={s.dot} data-part="dot"><i /></span>
        </div>
      )}
    </div>
  );
}

const clamp = (n: number, low: number, high: number) => Math.min(high, Math.max(low, n));

/** The line's course, in pixels from the top left of the sections. */
function plan(root: HTMLElement): Route | null {
  const box = root.getBoundingClientRect();
  const labels = [...root.querySelectorAll<HTMLElement>("[data-stop]")];
  const stops = labels.map((label): Point => {
    const r = label.getBoundingClientRect();
    return { x: r.left - box.left + 3, y: r.top - box.top + r.height / 2 };
  });
  const first = stops[0];
  const footer = [...document.querySelectorAll("footer")].at(-1);
  if (!first || !footer) return null;

  const rail = Math.round(first.x - 3 - Math.min(30, (first.x - 3) / 2));
  const middle = box.width / 2;
  const r = Math.min(14, first.y / 4);
  const y1 = Math.round(first.y * 0.45);
  const end = Math.round(footer.getBoundingClientRect().top - box.top);
  const y2 = end - y1;
  return {
    rail,
    from: y1 + r,
    to: y2 - r,
    into: `M${middle},0V${y1 - r}Q${middle},${y1} ${middle - r},${y1}H${rail + r}Q${rail},${y1} ${rail},${y1 + r}`,
    out: `M${rail},${y2 - r}Q${rail},${y2} ${rail + r},${y2}H${middle - r}Q${middle},${y2} ${middle},${y2 + r}V${end}`,
    outEnd: end,
    stops,
    width: Math.floor(box.width),
    height: end,
  };
}
