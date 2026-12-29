"use client";

import { useEffect, useRef, useState, type CSSProperties } from "react";
import { Icon, LAYER_ICON } from "@/components/report/Icons";
import { LAYER_TEXT } from "@/report/layerText";
import type { Showcase } from "@/scan/server";
import { AppIcon } from "./AppIcon";
import { showcaseName, showcaseNote } from "./showcaseText";
import { useReveal } from "./useReveal";
import { VerdictPanel } from "./VerdictPanel";
import s from "./ScanPipeline.module.css";

/**
 * The "How we check" view: a real extension goes through the three checks to
 * its verdict. Its name, verdict and date are its saved report's, read on the
 * server (getShowcase), and only an Allowed one is ever shown; without one, a
 * made-up extension takes its place and the caption says so.
 *
 * The picture is decorative (aria-hidden) and told in text below. It waits as
 * dashed outlines, fills in once when first seen (under five seconds, so it
 * needs no pause button), then rests; the finished picture is what the server
 * HTML shows. A tick says that a check ran.
 */

/** Three of the things each layer looks at, in plain words. The methodology page has them all. */
const LAYERS = [
  { layer: "security", looksAt: ["Password capture", "Data transfers", "Hidden code"] },
  { layer: "privacy", looksAt: ["Permissions", "Site access", "Screen capture"] },
  { layer: "governance", looksAt: ["Store rules", "Store listing", "Stated purpose"] },
] as const;

type Wires = { width: number; height: number; into: string[]; out: string[] };

export function ScanPipeline({ showcase }: { showcase: Showcase | null }) {
  const [wires, setWires] = useState<Wires | null>(null);
  const canvas = useRef<HTMLDivElement>(null);
  const stage = useReveal(canvas, 0.35);

  // Connector paths follow the cards, in both the wide and the stacked layout.
  useEffect(() => {
    const root = canvas.current;
    if (!root) return;
    const measure = () => setWires(route(root));
    measure();
    const ro = new ResizeObserver(measure);
    ro.observe(root);
    root.querySelectorAll("[data-node]").forEach((node) => ro.observe(node));
    return () => ro.disconnect();
  }, []);

  const { title, maker } = showcase ? showcaseName(showcase.name) : { title: "Tab manager", maker: "Example" };
  const verdict = showcase?.verdictLabel ?? "Allowed";

  return (
    <figure className={s.figure}>
      <div ref={canvas} className={s.canvas} data-reveal={stage} aria-hidden="true">
        {wires && (
          <svg className={s.wires} aria-hidden="true" viewBox={`0 0 ${wires.width} ${wires.height}`} width={wires.width} height={wires.height}>
            {[...wires.into, ...wires.out].map((d, i) => <path key={`track${i}`} className={s.track} d={d} />)}
            {wires.into.map((d, i) => <path key={`in${i}`} className={s.into} d={d} pathLength={1} style={{ "--i": i } as CSSProperties} />)}
            {wires.out.map((d, i) => <path key={`out${i}`} className={s.out} d={d} pathLength={1} style={{ "--i": i } as CSSProperties} />)}
          </svg>
        )}

        <div className={`${s.node} ${s.source}`} data-node="source">
          <p className={`${s.head} ${s.slot}`}>
            <Puzzle />
            <span><strong>The extension</strong><span>Files and store listing</span></span>
          </p>
          <p className={`${s.head} ${s.filled}`}>
            {!showcase ? <AppIcon name="Tab manager" className={s.icon} />
              // eslint-disable-next-line @next/next/no-img-element -- a data: address
              : showcase.icon ? <img src={showcase.icon} alt="" width={40} height={40} className={s.icon} /> : <Puzzle />}
            <span><strong>{title}</strong><span>{maker ?? "Chrome Web Store"}</span></span>
          </p>
        </div>

        <ul className={s.layers}>
          {LAYERS.map(({ layer, looksAt }, i) => (
            <li key={layer} className={`${s.node} ${s.layer}`} data-node="layer" style={{ "--i": i } as CSSProperties}>
              <p className={s.head}>
                <span className={s.glyph}><Icon name={LAYER_ICON[layer]} size={34} /></span>
                <span><strong>{LAYER_TEXT[layer].name}</strong><span>{LAYER_TEXT[layer].question}</span></span>
              </p>
              <ul className={s.looks}>
                {looksAt.map((text, row) => (
                  <li key={text} style={{ "--row": row } as CSSProperties}>
                    <svg viewBox="0 0 24 24" aria-hidden="true"><path d="m5 12.5 4.5 4.5L19 7.5" pathLength={1} /></svg>
                    {text}
                  </li>
                ))}
              </ul>
            </li>
          ))}
        </ul>

        <div className={`${s.node} ${s.verdict}`} data-node="verdict">
          <p className={`${s.waiting} ${s.slot}`}><b>Verdict</b><span>Allowed, Needs&nbsp;review or Blocked</span></p>
          <div className={s.filled}><VerdictPanel tone="allow" label={verdict} /></div>
        </div>
      </div>

      <figcaption className={s.note}>
        <span className="visually-hidden">
          {`${showcase?.name ?? "A made-up tab manager"} goes through three checks: Security, such as password capture, data transfers and hidden code; Privacy, such as permissions, site access and screen capture; and Governance, such as store rules, the store listing and its stated purpose. Its verdict is ${verdict}. `}
        </span>
        {showcase ? (
          <>
            {showcaseNote(showcase)}{" "}
            <a href={`/scan/results/${showcase.id}`}>See the report</a>
          </>
        ) : "Example, not a real scan."}
      </figcaption>
    </figure>
  );
}

function Puzzle() {
  return (
    <span className={s.puzzle}>
      <svg viewBox="0 0 16 16" aria-hidden="true"><path d="M3 5h2.6a1.4 1.4 0 1 1 2.8 0H11v2.6a1.4 1.4 0 1 1 0 2.8V13H8.4a1.4 1.4 0 1 0-2.8 0H3v-2.6a1.4 1.4 0 1 0 0-2.8z" /></svg>
    </span>
  );
}

/* Connector routing, in canvas pixels. Offsets ignore the cards' entrance transforms. */
function route(root: HTMLElement): Wires {
  const box = (el: HTMLElement) => {
    let x = 0;
    let y = 0;
    let node: HTMLElement | null = el;
    while (node && node !== root) {
      x += node.offsetLeft;
      y += node.offsetTop;
      node = node.offsetParent as HTMLElement | null;
    }
    return { l: x, t: y, r: x + el.offsetWidth, b: y + el.offsetHeight, cy: y + el.offsetHeight / 2 };
  };
  const source = box(root.querySelector<HTMLElement>("[data-node=source]")!);
  const layers = [...root.querySelectorAll<HTMLElement>("[data-node=layer]")].map(box);
  const verdict = box(root.querySelector<HTMLElement>("[data-node=verdict]")!);
  const size = { width: root.clientWidth, height: root.clientHeight };
  const first = layers[0];
  if (!first) return { ...size, into: [], out: [] };

  if (first.t < source.b) {
    const inX = (source.r + first.l) / 2;
    const outX = (first.r + verdict.l) / 2;
    return {
      ...size,
      into: layers.map((l) => elbow(source.r, source.cy, inX, l.cy, l.l)),
      out: layers.map((l) => elbow(l.r, l.cy, outX, verdict.cy, verdict.l)),
    };
  }

  // Stacked: links run down the left gutter into each layer, and down the
  // right gutter from each layer into the verdict.
  const left = first.l - 11;
  const right = first.r + 11;
  const r = 9;
  return {
    ...size,
    into: layers.map((l) => `M${left},${source.b}V${l.cy - r}Q${left},${l.cy} ${left + r},${l.cy}H${l.l}`),
    out: layers.map(
      (l) =>
        `M${l.r},${l.cy}H${right - r}Q${right},${l.cy} ${right},${l.cy + r}` +
        `V${verdict.cy - r}Q${right},${verdict.cy} ${right - r},${verdict.cy}H${verdict.r}`,
    ),
  };
}

/** Horizontal, vertical, horizontal, with rounded corners. */
function elbow(x1: number, y1: number, midX: number, y2: number, x2: number): string {
  const dy = y2 - y1;
  if (Math.abs(dy) < 1) return `M${x1},${y1}H${x2}`;
  const dir = Math.sign(dy);
  const r = Math.min(10, Math.abs(dy) / 2, midX - x1, x2 - midX);
  return `M${x1},${y1}H${midX - r}Q${midX},${y1} ${midX},${y1 + dir * r}V${y2 - dir * r}Q${midX},${y2} ${midX + r},${y2}H${x2}`;
}
