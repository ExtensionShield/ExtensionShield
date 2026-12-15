"use client";

import { useEffect, useRef, useState, type CSSProperties } from "react";
import { Icon, LAYER_ICON } from "@/components/report/Icons";
import type { ExampleFact, ExampleLayer, ExampleScan } from "./examples";
import { usePlayback } from "./usePlayback";
import x from "./Section.module.css";
import styles from "./ScanPipeline.module.css";

/**
 * "From store link to verdict": an illustrated scan that plays itself.
 *
 * A store link goes into the scanner, the extension's files and listing are
 * read, the three layers of the decision table run, and their results meet in
 * a verdict that names what decided it. The made-up examples (examples.ts)
 * take turns, and each is worded by the report's own model.
 *
 * The animated stage is decorative (aria-hidden); the visually hidden summary
 * carries the same story as text. One clock drives everything: it runs only
 * while motion is allowed, the stage is on screen, the tab is visible and the
 * pause button (WCAG 2.2.2) is off. Without motion, and in the server HTML,
 * each example is shown in its finished state.
 */

const STEPS = {
  security: (files: number) => [`Reading ${files} files`, "Checking code patterns"],
  privacy: () => ["Reading permissions", "Checking site access"],
  governance: () => ["Reading the store listing", "Comparing it with the files"],
} as const;

const KIND: Record<ExampleFact["kind"], string> = { reach: "Could reach", code: "Found in code", listing: "Store listing" };

const SCALE = [
  { tone: "allow", word: "Allowed" },
  { tone: "review", word: "Needs review" },
  { tone: "block", word: "Blocked" },
] as const;

/*
 * Timeline of one example, in milliseconds. Before the scan and after it the
 * cards rest as outlines, so the empty stage already reads as the flow.
 */
const TYPE_START = 300;
const TYPE_STEP = 18;
const T = {
  source: 1450,
  sourceDone: 2350,
  wireOut: 6300,
  verdict: 6800,
  scale: 7200,
  leave: 13600,
  total: 14400,
} as const;
const LAYER_TIMES = [
  { start: 2550, step: 3450, done: 4750 },
  { start: 2710, step: 3750, done: 5400 },
  { start: 2870, step: 4050, done: 6050 },
] as const;
const SETTLED = T.scale + 600;

type NodeState = "hidden" | "scanning" | "done";

type Frame = {
  typed: number;
  source: "hidden" | "typing" | NodeState;
  layers: NodeState[];
  steps: number[];
  wireIn: boolean[];
  wireOut: boolean[];
  verdict: "hidden" | "waiting" | "shown";
  scale: boolean;
  leaving: boolean;
};

function frameAt(t: number, urlLength: number): Frame {
  const leaving = t >= T.leave;
  const at = (start: number) => t >= start && !leaving;
  const typed = Math.max(0, Math.min(urlLength, Math.floor((t - TYPE_START) / TYPE_STEP)));
  return {
    typed,
    source: !at(TYPE_START) ? "hidden" : t < T.source ? "typing" : t < T.sourceDone ? "scanning" : "done",
    layers: LAYER_TIMES.map(({ start, done }) => (!at(start) ? "hidden" : t < done ? "scanning" : "done")),
    steps: LAYER_TIMES.map(({ step }) => (t < step ? 0 : 1)),
    wireIn: LAYER_TIMES.map(({ start }) => t >= start - 200),
    wireOut: LAYER_TIMES.map((_, i) => t >= T.wireOut + i * 110),
    verdict: !at(T.source) ? "hidden" : t < T.verdict ? "waiting" : "shown",
    scale: at(T.scale),
    leaving,
  };
}

const frameKey = (f: Frame) => JSON.stringify(f);

/** The word in a layer's corner: its level, or for a layer with nothing found but gaps, its coverage. */
function status(layer: ExampleLayer) {
  return layer.level === "none" && layer.coverage !== "complete" ? (layer.coverageLabel ?? layer.levelLabel) : layer.levelLabel;
}

type Wires = { width: number; height: number; into: string[]; out: string[] };

/** "Example tab manager" becomes "Tab manager" on its button. */
const shortName = (name: string) => name.replace(/^Example (.)/, (_, c: string) => c.toUpperCase());

export function ScanPipeline({ examples }: { examples: readonly ExampleScan[] }) {
  const [example, setExample] = useState(0);
  const [live, setLive] = useState(() => frameAt(0, examples[0]?.url.length ?? 0));
  const [run, setRun] = useState(0);
  const [wires, setWires] = useState<Wires | null>(null);
  const clock = useRef({ t: 0, example: 0 });
  const stage = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLDivElement>(null);
  const { motion, onScreen, pageVisible, paused, setPaused } = usePlayback(stage, 0.35);
  const playing = motion && onScreen === true && pageVisible && !paused;
  const exampleAt = (index: number) => examples[index] ?? examples[0];

  const show = (t: number, index: number) => {
    clock.current = { t, example: index };
    const next = frameAt(t, exampleAt(index)?.url.length ?? 0);
    setLive((prev) => (frameKey(prev) === frameKey(next) ? prev : next));
  };

  useEffect(() => {
    if (!playing) return;
    let raf = 0;
    let last = performance.now();
    const tick = (now: number) => {
      let t = clock.current.t + Math.min(now - last, 100);
      let index = clock.current.example;
      last = now;
      if (t >= T.total) {
        t = 0;
        index = (index + 1) % examples.length;
        setExample(index);
        setRun((r) => r + 1);
      }
      show(t, index);
      raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [playing, examples.length]);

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

  const choose = (index: number) => {
    setExample(index);
    setRun((r) => r + 1);
    show(motion && !paused ? 0 : SETTLED, index);
  };

  const ex = exampleAt(example);
  if (!ex) return null;
  // Without motion (and in the server HTML) each example is shown finished; with it, from an empty stage.
  const frame = motion ? live : frameAt(SETTLED, ex.url.length);
  const { total, unanalyzed } = ex.files;
  const decider = ex.layers.findIndex((l) => l.deciding);

  return (
    <section id="what-we-check" className={styles.section} aria-labelledby="pipeline-heading">
      <div className={styles.headRow}>
        <header className={styles.heading}>
          <p className={x.kicker}>How it decides</p>
          <h2 id="pipeline-heading">From store link to verdict</h2>
          <p>Every scan runs three checks. The verdict tells you which one decided it.</p>
        </header>
        <a className={`button ${styles.cta}`} href="/scan">
          Scan an extension
          <svg viewBox="0 0 16 16" aria-hidden="true"><path d="M3 8h9.5M8.5 4l4 4-4 4" /></svg>
        </a>
      </div>

      <div className={styles.tabs}>
        <div className={styles.examples} role="group" aria-label="Examples">
          {examples.map((e, i) => (
            <button
              key={e.id}
              type="button"
              className={styles.example}
              data-tone={e.tone}
              aria-pressed={i === example}
              aria-label={`${e.name}: ${e.verdictLabel}`}
              onClick={() => choose(i)}
            >
              <span className={styles.exampleDot} />
              {shortName(e.name)}
              {i === example && motion && (
                <span
                  key={run}
                  className={styles.progress}
                  data-playing={playing}
                  style={{ "--loop-ms": `${T.total}ms` } as CSSProperties}
                />
              )}
            </button>
          ))}
        </div>
        {motion && (
          <button
            type="button"
            className={styles.toggle}
            aria-pressed={paused}
            aria-label="Pause scan animation"
            onClick={() => setPaused((p) => !p)}
          >
            <svg aria-hidden="true" viewBox="0 0 12 12" width="12" height="12">
              {paused ? <path d="M3 1.5v9l7.5-4.5z" /> : <path d="M2.5 1.5h2.5v9H2.5zM7 1.5h2.5v9H7z" />}
            </svg>
          </button>
        )}
      </div>

      <div className={styles.stage} ref={stage} aria-hidden="true" data-leaving={frame.leaving}>
        <div className={styles.canvas} ref={canvas} id="step-by-step-guide">
          {wires && (
            <svg
              className={styles.wires}
              aria-hidden="true"
              viewBox={`0 0 ${wires.width} ${wires.height}`}
              width={wires.width}
              height={wires.height}
            >
              {wires.into.map((d, i) => (
                <g key={`in${i}`} className={styles.wire} data-on={frame.wireIn[i]} data-flowing={frame.layers[i] === "scanning"}>
                  <path className={styles.track} d={d} />
                  <path className={styles.flow} d={d} pathLength={1} />
                  <path className={styles.packet} d={d} pathLength={1} />
                </g>
              ))}
              {wires.out.map((d, i) => (
                <g key={`out${i}`} className={styles.wire} data-on={frame.wireOut[i]} data-tone={ex.layers[i]?.tone}
                  data-decider={frame.verdict === "shown" && decider === i}
                >
                  <path className={styles.track} d={d} />
                  <path className={styles.flow} d={d} pathLength={1} />
                </g>
              ))}
            </svg>
          )}

          <div className={`${styles.node} ${styles.source}`} data-node="source" data-state={frame.source}>
            <div className={styles.sourceHead}>
              <span className={styles.extIcon}><PuzzleIcon /></span>
              <span className={styles.swap}>
                <span className={styles.sourceName} data-part="slot">
                  <strong>The extension</strong>
                  <span>Files and store listing</span>
                </span>
                <span className={styles.sourceName} data-part="filled">
                  <strong>{ex.name}</strong>
                  <span>Chrome Web Store</span>
                </span>
              </span>
            </div>
            <p className={styles.link}>
              <span className={styles.typed}><span dir="ltr">{ex.url.slice(0, frame.typed)}</span></span>
              {frame.source === "typing" && <span className={styles.caret} />}
            </p>
            <span className={styles.status} data-done={frame.source === "done"}>
              <span className={styles.working}><span className={styles.spinner} />Reading files</span>
              <span className={styles.doneText}>
                <CheckIcon />
                {unanalyzed ? `${total - unanalyzed} of ${total} files analyzed` : `${total} files and the listing`}
              </span>
            </span>
            {unanalyzed > 0 && <span className={styles.gap}>{unanalyzed} files not analyzed</span>}
          </div>

          <ul className={styles.layers} aria-label="Analysis layers">
            {ex.layers.map((layer, i) => {
              const time = LAYER_TIMES[i];
              if (!time) return null;
              const state = frame.layers[i] ?? "hidden";
              const steps = STEPS[layer.dimension](total);
              return (
                <li
                  key={layer.dimension}
                  className={`${styles.node} ${styles.layer}`}
                  data-node="layer"
                  data-state={state}
                  data-tone={layer.tone}
                  data-decider={frame.verdict === "shown" && decider === i}
                  style={{ "--scan-ms": `${time.done - time.start}ms` } as CSSProperties}
                >
                  <div className={styles.layerHead}>
                    <span className={styles.glyph}><Icon name={LAYER_ICON[layer.dimension]} size={14} /></span>
                    <span className={styles.layerName}>{layer.name}</span>
                    <span className={styles.layerStatus}>
                      <span className={styles.spinner} />
                      <span className={styles.level}>{status(layer)}</span>
                    </span>
                  </div>
                  <p className={styles.question}>{layer.question}</p>
                  <div className={styles.result}>
                    <span key={frame.steps[i]} className={styles.step}>{steps[frame.steps[i] ?? 0]}</span>
                    <ul className={styles.facts}>
                      {layer.facts.length > 0 ? (
                        layer.facts.map((f) => (
                          <li key={`${f.kind}-${f.text}`} className={styles.fact} data-kind={f.kind}>
                            <span className={styles.factKind}>{KIND[f.kind]}</span>
                            <span className={styles.factText}>{f.text}</span>
                            {f.detail && <code className={styles.factDetail}>{f.detail}</code>}
                          </li>
                        ))
                      ) : (
                        <li className={styles.fact} data-kind={layer.coverage === "complete" ? "clear" : "gap"}>
                          {layer.coverage === "complete" && <CheckIcon />}
                          <span className={styles.factText}>
                            {layer.coverage === "complete" ? layer.coverageLabel : layer.levelLabel}
                          </span>
                        </li>
                      )}
                    </ul>
                  </div>
                </li>
              );
            })}
          </ul>

          <div
            className={`${styles.node} ${styles.verdict}`}
            data-node="verdict"
            id="how-verdicts-are-decided"
            data-state={frame.verdict}
            data-tone={ex.tone}
          >
            <span className={styles.kicker}>Verdict</span>
            <span className={styles.waiting} data-part="slot">Allowed, Needs review or Blocked</span>
            <span className={styles.waiting} data-part="busy">Waiting for three checks</span>
            <div className={styles.outcome}>
              <strong className={styles.word}>{ex.verdictLabel}</strong>
              <p className={styles.reason}>{ex.sentence}</p>
              <ol className={styles.scale} data-on={frame.scale}>
                {SCALE.map(({ tone, word }) => (
                  <li key={tone} data-active={tone === ex.tone}>{word}</li>
                ))}
              </ol>
              <p className={styles.decided}><span className={styles.dot} />{ex.decidedBy}</p>
            </div>
          </div>
        </div>
      </div>

      <div className={styles.foot}>
        <ul className={styles.legend} aria-label="How to read the evidence">
          <li data-kind="reach"><span className={styles.swatch} /><strong>Could reach:</strong> access it asks for, not something we saw it do</li>
          <li data-kind="code"><span className={styles.swatch} /><strong>Found in code:</strong> a code pattern we located, with its file and line</li>
          <li data-kind="gap"><span className={styles.swatch} /><strong>Not analyzed:</strong> files the scan couldn’t check, so it can’t be Allowed</li>
        </ul>
        <p className={styles.note}>Illustration, not a real scan.</p>
      </div>

      <div className={styles.srOnly}>
        <p>
          An illustrated scan of made-up extensions. You paste a Chrome Web Store link and we read the extension’s
          files and its store listing. Three layers are checked: Security, what the code could do; Privacy, what it can
          access; and Governance, whether it matches what the developer says. The verdict is Allowed, Needs review or
          Blocked, and it names the layer that decided it.
        </p>
        <ul>{examples.map((e) => <li key={e.id}>{e.summary}</li>)}</ul>
      </div>
    </section>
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

function PuzzleIcon() {
  return (
    <svg aria-hidden="true" viewBox="0 0 16 16" width="16" height="16" fill="none" stroke="currentColor" strokeWidth="1.4" strokeLinejoin="round">
      <path d="M3 5h2.6a1.4 1.4 0 1 1 2.8 0H11v2.6a1.4 1.4 0 1 1 0 2.8V13H8.4a1.4 1.4 0 1 0-2.8 0H3v-2.6a1.4 1.4 0 1 0 0-2.8z" />
    </svg>
  );
}

function CheckIcon() {
  return (
    <svg aria-hidden="true" viewBox="0 0 12 12" width="12" height="12" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round">
      <path d="M2.5 6.25 5 8.5l4.5-5" />
    </svg>
  );
}
