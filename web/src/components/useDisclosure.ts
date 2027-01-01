"use client";

import { useEffect, useId, useRef, useState, type FocusEvent, type KeyboardEvent } from "react";

/**
 * Buttons that each show and hide a panel, one panel at a time. Escape closes
 * it and returns focus to its button; a click outside, or focus moving on,
 * closes it too. Spread `rootProps` on the element around them all, and
 * `buttonProps(key)` and `panelProps(key)` on each button and its panel.
 */
export function useDisclosureGroup<Root extends HTMLElement>() {
  const id = useId();
  const [open, setOpen] = useState<string | null>(null);
  const root = useRef<Root>(null);
  const button = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    if (open === null) return;
    const onPointer = (e: PointerEvent) => {
      if (!root.current?.contains(e.target as Node)) setOpen(null);
    };
    document.addEventListener("pointerdown", onPointer);
    return () => document.removeEventListener("pointerdown", onPointer);
  }, [open]);

  return {
    open,
    rootProps: {
      ref: root,
      onKeyDown: (e: KeyboardEvent) => {
        if (e.key !== "Escape" || open === null) return;
        // Closes this panel only, not the mobile menu around it.
        e.stopPropagation();
        setOpen(null);
        button.current?.focus();
      },
      onBlur: (e: FocusEvent) => {
        // No relatedTarget: Safari does not focus a clicked button, and closing
        // now would hide the panel before that click lands.
        if (e.relatedTarget && !root.current?.contains(e.relatedTarget as Node)) setOpen(null);
      },
      onFocus: (e: FocusEvent) => {
        // Tab went on to another button. A click there opens its own panel, and
        // closing this one before it lands would move that button away.
        if (open === null || e.target === button.current || !e.target.matches(":focus-visible")) return;
        if (!document.getElementById(`${id}${open}`)?.contains(e.target)) setOpen(null);
      },
    },
    buttonProps: (key: string) => ({
      ref: open === key ? button : undefined,
      type: "button" as const,
      "aria-expanded": open === key,
      "aria-controls": `${id}${key}`,
      onClick: () => setOpen((o) => (o === key ? null : key)),
    }),
    panelProps: (key: string) => ({ id: `${id}${key}`, hidden: open !== key }),
  };
}

/** One button and its panel. */
export function useDisclosure<Root extends HTMLElement>() {
  const { rootProps, buttonProps, panelProps } = useDisclosureGroup<Root>();
  return { rootProps, buttonProps: buttonProps(""), panelProps: panelProps("") };
}
