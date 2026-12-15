"use client";

import { useEffect, useId, useState, type ReactNode } from "react";
import { Icon } from "./Icons";

/** A sidebar card that is open on wide screens and starts collapsed on phones. */
export function SidebarCard({ title, className, children }: { title: string; className?: string; children: ReactNode }) {
  const [open, setOpen] = useState(true);
  const id = useId();

  useEffect(() => {
    // Collapse on phones once, after hydration, so the server HTML stays complete.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    if (window.matchMedia("(max-width: 768px)").matches) setOpen(false);
  }, []);

  return (
    <section className={className} data-open={open}>
      <h2>
        <button type="button" aria-expanded={open} aria-controls={id} onClick={() => setOpen((o) => !o)}>
          {title}
          <Icon name="chevronDown" size={16} />
        </button>
      </h2>
      <div id={id} hidden={!open}>
        {children}
      </div>
    </section>
  );
}
