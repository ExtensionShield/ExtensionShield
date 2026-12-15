"use client";

import { useEffect, useRef, useState, useSyncExternalStore, type CSSProperties } from "react";
import { useHeroPaused } from "./heroMotion";
import { usePlayback } from "./usePlayback";
import s from "./RotatingWord.module.css";

const HOLD_MS = 2600;

const noSubscribe = () => () => {};

/**
 * The last word of the hero headline, changing in place. Screen readers and
 * search engines get `label`, the whole phrase; the moving words are hidden
 * from them. The server HTML shows the first word only. It holds still with
 * reduced motion, off screen, in a background tab, and while the hero's
 * pause button (in HeroDemo) is pressed.
 */
export function RotatingWord({ words, label, className }: { words: string[]; label: string; className?: string }) {
  const ref = useRef<HTMLSpanElement>(null);
  const hydrated = useSyncExternalStore(noSubscribe, () => true, () => false);
  const { motion, onScreen, pageVisible } = usePlayback(ref, 0.2);
  const [heroPaused] = useHeroPaused();
  const [turn, setTurn] = useState({ index: 0, prev: -1 });
  const playing = hydrated && motion && onScreen === true && pageVisible && !heroPaused && words.length > 1;

  useEffect(() => {
    if (!playing) return;
    const t = setTimeout(() => setTurn(({ index }) => ({ index: (index + 1) % words.length, prev: index })), HOLD_MS);
    return () => clearTimeout(t);
  }, [playing, turn, words.length]);

  const shown = hydrated ? words : words.slice(0, 1);
  return (
    <span ref={ref} className={className}>
      <span className="visually-hidden">{label}</span>
      <span className={s.slot} aria-hidden="true">
        {shown.map((word, i) => (
          <span
            key={word}
            className={s.word}
            data-state={i === turn.index ? (turn.prev < 0 ? "still" : "in") : i === turn.prev ? "out" : "idle"}
          >
            {[...word].map((ch, j) => (
              <span key={j} className={s.ch} style={{ "--i": j } as CSSProperties}>
                {ch}
              </span>
            ))}
          </span>
        ))}
      </span>
    </span>
  );
}
