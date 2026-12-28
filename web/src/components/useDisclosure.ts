"use client";

import { useEffect, useId, useRef, useState, type FocusEvent, type KeyboardEvent } from "react";

/**
 * A button that shows and hides a panel. Escape closes it and returns focus to
 * the button; a click outside, or focus moving outside, closes it too. Spread
 * `rootProps` on the element around both, `buttonProps` on the button and
 * `panelProps` on the panel.
 */
export function useDisclosure<Root extends HTMLElement>() {
  const id = useId();
  const [open, setOpen] = useState(false);
  const root = useRef<Root>(null);
  const button = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (!open) return;
    const onPointer = (e: PointerEvent) => {
      if (!root.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("pointerdown", onPointer);
    return () => document.removeEventListener("pointerdown", onPointer);
  }, [open]);

  return {
    rootProps: {
      ref: root,
      onKeyDown: (e: KeyboardEvent) => {
        if (e.key !== "Escape" || !open) return;
        // Closes this panel only, not the mobile menu around it.
        e.stopPropagation();
        setOpen(false);
        button.current?.focus();
      },
      onBlur: (e: FocusEvent) => {
        // No relatedTarget: Safari does not focus a clicked button, and closing
        // now would hide the panel before that click lands.
        if (e.relatedTarget && !root.current?.contains(e.relatedTarget as Node)) setOpen(false);
      },
    },
    buttonProps: {
      ref: button,
      type: "button" as const,
      "aria-expanded": open,
      "aria-controls": id,
      onClick: () => setOpen((o) => !o),
    },
    panelProps: { id, hidden: !open },
  };
}
