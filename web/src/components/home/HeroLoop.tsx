"use client";

import { useEffect, useRef, useState, type ReactNode } from "react";
import s from "./HeroDemo.module.css";

/**
 * Runs the hero picture: ExtensionShield is added from the store, the loose
 * extensions fly into its grid, get checked, are paused, and are turned off
 * before a bank and a shop open. Each step is only a value in data-step;
 * HeroDemo.module.css says what it looks like.
 *
 * It waits while the picture is off screen. With reduced motion or without
 * JavaScript there is no loop: the picture rests on the checked grid.
 */
const STEPS = [
  ["store", 600],
  ["to-add", 750],
  ["ask", 1200],
  ["added", 1500],
  ["tidy", 1900],
  ["checked", 2000],
  ["to-pause", 700],
  ["paused", 1400],
  ["to-privacy", 1000],
  ["privacy", 1100],
  ["private", 1000],
  ["bank", 2000],
  ["shop", 2400],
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

  return <div ref={canvas} className={s.scene} data-step={STEPS[step]![0]}>{children}</div>;
}
