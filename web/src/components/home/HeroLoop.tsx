"use client";

import { useEffect, useRef, useState, type ReactNode } from "react";
import s from "./HeroDemo.module.css";

/**
 * Runs the hero picture: a pile of extensions, tidied into our popup, checked,
 * paused, and turned off before banking. Each step is only a value in
 * data-step; HeroDemo.module.css says what it looks like.
 *
 * It waits while the picture is off screen. With reduced motion or without
 * JavaScript there is no loop: the picture rests on the checked grid.
 */
const STEPS = [
  ["messy", 1500],
  ["tidy", 2100],
  ["checked", 2300],
  ["to-pause", 650],
  ["paused", 1700],
  ["to-privacy", 800],
  ["privacy", 1000],
  ["private", 2500],
] as const;

export function HeroLoop({ children }: { children: ReactNode }) {
  const canvas = useRef<HTMLDivElement>(null);
  const [step, setStep] = useState(0);
  const [seen, setSeen] = useState(false);

  useEffect(() => {
    const el = canvas.current;
    if (!el || matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const io = new IntersectionObserver(([entry]) => setSeen(entry?.isIntersecting ?? false), { threshold: 0.4 });
    io.observe(el);
    return () => io.disconnect();
  }, []);

  useEffect(() => {
    if (!seen) return;
    const timer = setTimeout(() => setStep((step + 1) % STEPS.length), STEPS[step]![1]);
    return () => clearTimeout(timer);
  }, [seen, step]);

  return <div ref={canvas} className={s.window} data-step={STEPS[step]![0]}>{children}</div>;
}
