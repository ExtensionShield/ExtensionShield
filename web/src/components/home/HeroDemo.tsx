"use client";

import { useEffect, useRef, useState, type AnimationEvent, type CSSProperties } from "react";
import { Icon, LAYER_ICON } from "@/components/report/Icons";
import type { ExampleFact, ExampleLayer, ExampleScan } from "./examples";
import { usePlayback } from "./usePlayback";
import { useHeroPaused } from "./heroMotion";
import s from "./HeroDemo.module.css";

/*
 * The hero illustration: a made-up store listing, the install prompt it opens,
 * and the three checks drawn onto it one by one, ending in the verdict.
 *
 * Everything is placed on one 1120 by 400 grid. HTML boxes use it through
 * --u (one grid unit, scaled to the container in CSS) and the SVG lines use it
 * as their viewBox, so lines and boxes stay aligned at every width. Below
 * 920px the boxes fall into a single column and the lines are not drawn.
 *
 * The sequence is CSS animation, so it starts with the HTML. Script only
 * pauses it off screen and, after a pause on the finished verdict, fades it
 * out and plays it again. With reduced motion it is a still picture. The
 * pause button (WCAG 2.2.2) shows the finished picture and also holds the
 * headline's changing word; play starts the sequence from the beginning.
 */

const W = 1120;
const H = 400;
const WIN = { x: 230, y: 0, w: 660, h: 370 };
const DIALOG = { x: 498, y: 52, w: 360 };
/** The verdict comes out from under the prompt, between the visitor and "Add extension". */
const VERDICT = { x: 498, y: 252, w: 360 };

/** When each part starts, in ms. Each layer's parts follow its start. */
const T = { window: 100, listing: 300, cursor: 900, press: 1750, dialog: 1950, sweep: 2650, verdict: 7600 };
/** How long the finished verdict stays before the loop starts again, and the fade between runs. */
const LOOP = { hold: 4500, fade: 500 };
const LAYER_START = { security: 3300, privacy: 4500, governance: 6300 } as const;

/** Where each check points: its anchor, the end of its line, and its note. */
const POINT = {
  security: { anchor: [258, 90], end: 214, note: { x: 0, y: 72, w: 206 }, side: "left" },
  privacy: { anchor: [842, 145], end: 906, note: { x: 914, y: 128, w: 206 }, side: "right" },
  governance: { anchor: [258, 216], end: 214, note: { x: 0, y: 198, w: 206 }, side: "left" },
} as const;

const KIND: Record<ExampleFact["kind"], string> = { reach: "Could reach", code: "Found in code", listing: "Store listing" };

type Vars = CSSProperties & Record<`--${string}`, string | number>;
const at = (ms: number): Vars => ({ "--t": `${ms}ms` });
const box = ({ x, y, w }: { x: number; y: number; w: number }, h?: number): Vars => ({
  "--x": x,
  "--y": y,
  "--w": w,
  ...(h ? { "--h": h } : {}),
});

function roundedRect(x: number, y: number, w: number, h: number, r: number) {
  return `M${x + r} ${y}H${x + w - r}a${r} ${r} 0 0 1 ${r} ${r}V${y + h - r}a${r} ${r} 0 0 1 ${-r} ${r}H${x + r}a${r} ${r} 0 0 1 ${-r} ${-r}V${y + r}a${r} ${r} 0 0 1 ${r} ${-r}Z`;
}

/** Each part's start time: the heading, the question, then any facts. */
function noteTimes(layer: ExampleLayer) {
  const t = LAYER_START[layer.dimension];
  return { head: t + 500, question: t + 620, facts: layer.facts.map((_, i) => t + 800 + i * 300) };
}

function Note({ layer, n }: { layer: ExampleLayer; n: number }) {
  const p = POINT[layer.dimension];
  const time = noteTimes(layer);
  return (
    <li className={s.note} data-side={p.side} data-tone={layer.tone} style={box(p.note)}>
      <p className={s.noteHead} style={at(time.head)}>
        <span className={s.num}>{String(n).padStart(2, "0")}</span>
        <Icon name={LAYER_ICON[layer.dimension]} size={15} className={s.noteIcon} />
        <strong>{layer.name}</strong>
      </p>
      <p className={s.question} style={at(time.question)}>{layer.question}</p>
      {layer.facts.map((f, i) => (
        <p key={`${f.kind}-${f.text}`} className={s.fact} data-kind={f.kind} style={at(time.facts[i] ?? time.question)}>
          <span className={s.factKind}>{KIND[f.kind]}</span>
          <span className={s.factText}>{f.text}</span>
          {f.detail && <code className={s.factDetail}>{f.detail}</code>}
        </p>
      ))}
    </li>
  );
}

function Lines({ scan }: { scan: ExampleScan }) {
  const brackets = {
    security: roundedRect(254, 56, 64, 68, 15),
    governance: roundedRect(254, 172, 232, 88, 9),
  };
  return (
    <svg className={s.lines} viewBox={`0 0 ${W} ${H}`} aria-hidden="true">
      {scan.layers.map((layer) => {
        const p = POINT[layer.dimension];
        const t = LAYER_START[layer.dimension];
        const [ax, ay] = p.anchor;
        const bracket = layer.dimension === "privacy" ? null : brackets[layer.dimension];
        return (
          <g key={layer.dimension} data-tone={layer.tone}>
            {bracket && <path className={s.bracket} d={bracket} pathLength={1} style={at(t)} />}
            <path className={s.leader} d={`M${ax} ${ay}H${p.end}`} pathLength={1} style={at(t + 100)} />
            <circle className={s.ring} cx={ax} cy={ay} r={4.5} style={at(t + 50)} />
            <circle className={s.anchor} cx={ax} cy={ay} r={4.5} style={at(t + 50)} />
            <circle className={s.tick} cx={p.end} cy={ay} r={2} style={at(t + 450)} />
          </g>
        );
      })}
    </svg>
  );
}

export function HeroDemo({ scan, developer, warning, note }: {
  scan: ExampleScan;
  developer: string;
  warning: string;
  note: string;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const { motion, onScreen, pageVisible } = usePlayback(ref, 0.2);
  const [paused, setPaused] = useHeroPaused();
  const [run, setRun] = useState(0);
  const [done, setDone] = useState(false);
  const [leaving, setLeaving] = useState(false);
  const hold = onScreen === false || !pageVisible;

  // Loops while it can be seen: hold the verdict, fade out, start again.
  useEffect(() => {
    if (!motion || !done || hold || paused) return;
    const timer = leaving
      ? setTimeout(() => {
          setLeaving(false);
          setDone(false);
          setRun((r) => r + 1);
        }, LOOP.fade)
      : setTimeout(() => setLeaving(true), LOOP.hold);
    return () => clearTimeout(timer);
  }, [motion, done, hold, paused, leaving]);

  // Pause stops the loop on the finished picture; play starts it again from the beginning.
  const toggle = () => {
    setLeaving(false);
    if (paused) {
      setDone(false);
      setRun((r) => r + 1);
    }
    setPaused(!paused);
  };

  const ended = (e: AnimationEvent) => {
    if ((e.target as HTMLElement).dataset.end !== undefined) setDone(true);
  };

  return (
    <div ref={ref} className={s.stage}>
      <figure className={s.figure}>
      <div key={run} className={s.canvas} data-hold={hold} data-stopped={paused || undefined} aria-hidden="true" data-leaving={leaving || undefined} onAnimationEnd={ended}>
        <Lines scan={scan} />

        <div className={s.window} style={{ ...box(WIN, WIN.h), ...at(T.window) }}>
          <div className={s.toolbar}>
            <span className={s.dots}><i /><i /><i /></span>
            <span className={s.address}><Icon name="lock" size={11} />{scan.url}</span>
          </div>
          <div className={s.head} style={at(T.listing)}>
            <span className={s.appIcon}><Icon name="file" size={26} /></span>
            <span className={s.appName}>
              <strong>{scan.name}</strong>
              <span>{developer}</span>
            </span>
            <span className={s.add} style={at(T.press)}>Add to Chrome</span>
          </div>
          <div className={s.body} style={at(T.listing + 150)}>
            <span className={s.overline}>Overview</span>
            <span className={s.bars}><i /><i /><i /><i /><i /></span>
            <span className={s.overline}>Details</span>
            <span className={s.bars}><i /><i /><i /></span>
          </div>
          <div className={s.scrim} style={at(T.dialog)} />
        </div>

        <div className={s.dialog} style={{ ...box(DIALOG), ...at(T.dialog + 50) }}>
          <p className={s.dialogTitle}>Add “{scan.name}”?</p>
          <p className={s.canDo}>It can:</p>
          <p className={s.permission}>
            <span className={s.marker} style={at(LAYER_START.privacy)} />
            <Icon name="network" size={15} />
            <span>{warning}</span>
          </p>
          <p className={s.buttons}>
            <span>Cancel</span>
            <span>Add extension</span>
          </p>
        </div>

        <div className={s.sweep} style={{ ...box({ x: WIN.x, y: 40, w: WIN.w }, WIN.h - 40), ...at(T.sweep) }}><i /></div>

        <ol className={s.notes} style={at(LAYER_START.security)}>
          {scan.layers.map((layer, i) => <Note key={layer.dimension} layer={layer} n={i + 1} />)}
        </ol>

        <div className={s.verdict} data-tone={scan.tone} style={{ ...box(VERDICT), ...at(T.verdict) }}>
          <p className={s.kicker}><Icon name="shield" size={12} />Example verdict</p>
          <p className={s.word} style={at(T.verdict + 150)}>{scan.verdictLabel}</p>
          <p className={s.sentence} style={at(T.verdict + 300)}>{scan.sentence}</p>
          <p className={s.decided} style={at(T.verdict + 450)} data-end="">
            <span className={s.dot} />
            {scan.decidedBy}
          </p>
        </div>

        <svg className={s.cursor} viewBox="0 0 16 22" aria-hidden="true" style={{ ...box({ x: 792, y: 84, w: 16 }), ...at(T.cursor) }}>
          <path d="M1 1v17l4.6-4.2 3 6.6 3.1-1.4-3-6.4H15Z" />
        </svg>
      </div>

      <figcaption className={s.caption}>
        <span className={s.srOnly}>
          {`${note} ${scan.name} is made up. Its install prompt says it can “${warning}”. `}
          {scan.layers.map((l) => `${l.name}: ${l.levelLabel}${l.facts.length ? ` (${l.facts.map((f) => `${KIND[f.kind].toLowerCase()}: ${f.text}`).join("; ")})` : ""}. `).join("")}
          {`Verdict: ${scan.verdictLabel}. ${scan.sentence} ${scan.decidedBy}.`}
        </span>
      </figcaption>
      </figure>
      {motion && (
        <button
          type="button"
          className={s.toggle}
          aria-pressed={paused}
          aria-label="Pause hero animation"
          onClick={toggle}
        >
          <svg aria-hidden="true" viewBox="0 0 12 12" width="12" height="12">
            {paused ? <path d="M3 1.5v9l7.5-4.5z" /> : <path d="M2.5 1.5h2.5v9H2.5zM7 1.5h2.5v9H7z" />}
          </svg>
        </button>
      )}
    </div>
  );
}
