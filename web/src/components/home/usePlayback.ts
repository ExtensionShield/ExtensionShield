"use client";

import { useEffect, useState, type RefObject } from "react";

/**
 * What a homepage illustration needs to know before it moves (WCAG 2.2.2):
 * whether motion is allowed, whether it is on screen (null until the first
 * observation), whether the tab is visible, and whether the visitor paused it.
 * Until hydration `motion` is false, so the server HTML shows no controls.
 * `ref` must stay mounted: it is observed once.
 */
export function usePlayback(ref: RefObject<Element | null>, threshold: number) {
  const [motion, setMotion] = useState(false);
  const [onScreen, setOnScreen] = useState<boolean | null>(null);
  const [pageVisible, setPageVisible] = useState(true);
  const [paused, setPaused] = useState(false);

  useEffect(() => {
    const query = matchMedia("(prefers-reduced-motion: reduce)");
    const update = () => setMotion(!query.matches);
    update();
    query.addEventListener("change", update);
    return () => query.removeEventListener("change", update);
  }, []);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const io = new IntersectionObserver(([entry]) => setOnScreen(entry?.isIntersecting ?? false), { threshold });
    io.observe(el);
    const visibility = () => setPageVisible(document.visibilityState === "visible");
    visibility();
    document.addEventListener("visibilitychange", visibility);
    return () => {
      io.disconnect();
      document.removeEventListener("visibilitychange", visibility);
    };
  }, [ref, threshold]);

  return { motion, onScreen, pageVisible, paused, setPaused };
}

export type RevealStage = "final" | "armed" | "play";

/**
 * An entrance that plays once, the first time `ref` scrolls into view.
 * "final" in the server HTML, with reduced motion, and when the element is
 * already on screen as the page loads; "armed" while it waits below the fold;
 * "play" once it has been seen. Styles show the finished state unless armed or playing.
 */
export function useReveal(ref: RefObject<Element | null>, threshold: number): RevealStage {
  const [stage, setStage] = useState<RevealStage>("final");

  useEffect(() => {
    const el = ref.current;
    if (!el || matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    let first = true;
    const io = new IntersectionObserver(([entry]) => {
      const visible = entry?.isIntersecting ?? false;
      if (first) {
        first = false;
        if (visible) io.disconnect();
        else setStage("armed");
      } else if (visible) {
        setStage("play");
        io.disconnect();
      }
    }, { threshold });
    io.observe(el);
    return () => io.disconnect();
  }, [ref, threshold]);

  return stage;
}
