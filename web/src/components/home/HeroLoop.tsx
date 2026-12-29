"use client";

import { useEffect, useRef, useState, type ReactNode } from "react";
import s from "./HeroDemo.module.css";

/**
 * Runs the hero picture after its opening: Everyday, then Privacy, Pause all,
 * a checkout page, and Resume, over and over. Each step is only a value in
 * data-step; HeroDemo.module.css says what it looks like.
 *
 * Extensions are paused before the checkout page opens because that is what
 * works: Chrome keeps an extension's script in pages that were already open
 * until they are reloaded.
 *
 * It waits while the picture is off screen. With reduced motion or without
 * JavaScript there is no loop: the picture rests on Everyday.
 */
const STEPS = [
  ["everyday", 1500],
  ["to-privacy", 800],
  ["privacy", 2600],
  ["to-pause", 800],
  ["paused", 1700],
  ["checkout", 4000],
  ["to-shield", 800],
  ["reopen", 700],
  ["to-resume", 800],
] as const;

export function HeroLoop({ children }: { children: ReactNode }) {
  const canvas = useRef<HTMLDivElement>(null);
  const [step, setStep] = useState(0);
  const [opened, setOpened] = useState(false);
  const [seen, setSeen] = useState(false);

  useEffect(() => {
    const el = canvas.current;
    if (!el || matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    let gone = false;
    const io = new IntersectionObserver(([entry]) => setSeen(entry?.isIntersecting ?? false), { threshold: 0.4 });
    io.observe(el);
    void Promise.allSettled(el.getAnimations({ subtree: true }).map((a) => a.finished)).then(() => { if (!gone) setOpened(true); });
    return () => { gone = true; io.disconnect(); };
  }, []);

  const runs = opened && seen;
  useEffect(() => {
    if (!runs) return;
    const timer = setTimeout(() => setStep((step + 1) % STEPS.length), STEPS[step]![1]);
    return () => clearTimeout(timer);
  }, [runs, step]);

  return <div ref={canvas} className={s.canvas} data-step={STEPS[step]![0]} aria-hidden="true">{children}</div>;
}
