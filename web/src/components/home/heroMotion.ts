"use client";

import { useSyncExternalStore } from "react";

/**
 * One pause switch for the hero's moving parts: the changing word in the
 * headline and the illustration below it (WCAG 2.2.2, pause, stop, hide).
 */
let paused = false;
const listeners = new Set<() => void>();

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

function setHeroPaused(next: boolean) {
  paused = next;
  for (const listener of listeners) listener();
}

export function useHeroPaused(): [boolean, (next: boolean) => void] {
  return [useSyncExternalStore(subscribe, () => paused, () => false), setHeroPaused];
}
