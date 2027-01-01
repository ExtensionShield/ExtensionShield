"use client";

import { useEffect, useId, useRef, useState, type KeyboardEvent, type ReactNode } from "react";

export interface TabSpec {
  key: string;
  label: ReactNode;
}

/**
 * ARIA tabs (automatic activation): arrow keys, Home and End move between
 * tabs, and only the selected tab is in the tab order. Every panel is
 * server-rendered; the others are hidden, not removed. A link to a panel's
 * own id ("#evidence-coverage") opens its tab and scrolls to it.
 */
export function Tabs({
  tabs,
  panels,
  label,
  id,
  initial = 0,
  classNames,
}: {
  tabs: TabSpec[];
  panels: ReactNode[];
  label: string;
  /** What the panels' ids start with. */
  id: string;
  initial?: number;
  classNames: { list?: string; tab?: string; panel?: string };
}) {
  const [active, setActive] = useState(initial);
  const refs = useRef<(HTMLButtonElement | null)[]>([]);
  const base = useId();
  const keys = tabs.map((tab) => tab.key).join(" ");
  const panelId = (key: string) => `${id}-${key}`;

  useEffect(() => {
    const open = (hash: string) => {
      const index = keys.split(" ").findIndex((key) => hash === `#${id}-${key}`);
      if (index === -1) return;
      setActive(index);
      // The panel has no place on the page until it shows.
      requestAnimationFrame(() => refs.current[index]?.closest("section")?.scrollIntoView());
    };
    const onClick = (e: MouseEvent) => {
      const link = (e.target as Element | null)?.closest?.("a[href^='#']");
      if (link) open(link.getAttribute("href") ?? "");
    };
    const first = location.hash ? requestAnimationFrame(() => open(location.hash)) : 0;
    document.addEventListener("click", onClick);
    return () => {
      cancelAnimationFrame(first);
      document.removeEventListener("click", onClick);
    };
  }, [id, keys]);

  const move = (index: number) => {
    const next = (index + tabs.length) % tabs.length;
    setActive(next);
    refs.current[next]?.focus();
  };

  const onKeyDown = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    const keys: Record<string, number> = { ArrowRight: index + 1, ArrowLeft: index - 1, Home: 0, End: tabs.length - 1 };
    const target = keys[event.key];
    if (target === undefined) return;
    event.preventDefault();
    move(target);
  };

  return (
    <>
      <div className={classNames.list} role="tablist" aria-label={label}>
        {tabs.map((tab, i) => (
          <button
            key={tab.key}
            ref={(el) => {
              refs.current[i] = el;
            }}
            type="button"
            role="tab"
            id={`${base}-tab-${tab.key}`}
            aria-selected={active === i}
            aria-controls={panelId(tab.key)}
            tabIndex={active === i ? 0 : -1}
            className={classNames.tab}
            onClick={() => setActive(i)}
            onKeyDown={(e) => onKeyDown(e, i)}
          >
            {tab.label}
          </button>
        ))}
      </div>
      {tabs.map((tab, i) => (
        <div
          key={tab.key}
          role="tabpanel"
          id={panelId(tab.key)}
          aria-labelledby={`${base}-tab-${tab.key}`}
          className={classNames.panel}
          hidden={active !== i}
          tabIndex={0}
        >
          {panels[i]}
        </div>
      ))}
    </>
  );
}
