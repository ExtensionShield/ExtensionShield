"use client";

import { useId, useRef, useState, type KeyboardEvent, type ReactNode } from "react";

export interface TabSpec {
  key: string;
  label: ReactNode;
}

/**
 * ARIA tabs (automatic activation): arrow keys, Home and End move between
 * tabs, and only the selected tab is in the tab order. Every panel is
 * server-rendered; the others are hidden, not removed.
 */
export function Tabs({
  tabs,
  panels,
  label,
  initial = 0,
  classNames,
}: {
  tabs: TabSpec[];
  panels: ReactNode[];
  label: string;
  initial?: number;
  classNames: { list?: string; tab?: string; panel?: string };
}) {
  const [active, setActive] = useState(initial);
  const refs = useRef<(HTMLButtonElement | null)[]>([]);
  const base = useId();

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
            aria-controls={`${base}-panel-${tab.key}`}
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
          id={`${base}-panel-${tab.key}`}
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
