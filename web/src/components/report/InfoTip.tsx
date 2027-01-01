"use client";

import { useId } from "react";
import { Icon } from "./Icons";
import s from "./InfoTip.module.css";

/** An (i) that shows a short text on hover, on keyboard focus and on tap. Escape closes it. */
export function InfoTip({ about, children }: { about: string; children: string }) {
  const id = useId();
  return (
    <span className={s.info}>
      <button type="button" aria-label={`About ${about}`} aria-describedby={id} onClick={(e) => e.currentTarget.focus()} onKeyDown={(e) => e.key === "Escape" && e.currentTarget.blur()}>
        <Icon name="info" size={15} />
      </button>
      <span id={id} role="tooltip" className={s.tip}>{children}</span>
    </span>
  );
}
