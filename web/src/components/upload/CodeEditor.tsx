"use client";

import { useMemo, useRef, type KeyboardEvent } from "react";
import s from "./Upload.module.css";

const MAX_NUMBERED_LINES = 20_000;

/**
 * A plain text editor with line numbers. Tab inserts two spaces; Escape then
 * Tab leaves the field, so keyboard users are never trapped.
 */
export function CodeEditor({
  value,
  onChange,
  readOnly,
  label,
}: {
  value: string;
  onChange?: (next: string) => void;
  readOnly?: boolean;
  label: string;
}) {
  const gutter = useRef<HTMLDivElement>(null);
  const escaped = useRef(false);
  // One text node for the numbers, capped: a 2 MB file can have a million lines.
  const lines = Math.min(value.split("\n").length, MAX_NUMBERED_LINES);
  const numbers = useMemo(() => Array.from({ length: lines }, (_, i) => i + 1).join("\n"), [lines]);

  const onKeyDown = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === "Escape") {
      escaped.current = true;
      return;
    }
    if (e.key === "Tab" && !e.shiftKey && !readOnly && !escaped.current) {
      e.preventDefault();
      const el = e.currentTarget;
      const { selectionStart: start, selectionEnd: end } = el;
      const next = `${value.slice(0, start)}  ${value.slice(end)}`;
      onChange?.(next);
      requestAnimationFrame(() => el.setSelectionRange(start + 2, start + 2));
    }
    escaped.current = false;
  };

  return (
    <div className={s.code}>
      <div ref={gutter} className={s.gutter} aria-hidden="true">
        {numbers}
      </div>
      <textarea
        className={s.text}
        value={value}
        readOnly={readOnly}
        spellCheck={false}
        autoCapitalize="off"
        autoComplete="off"
        wrap="off"
        aria-label={label}
        onChange={(e) => onChange?.(e.target.value)}
        onKeyDown={onKeyDown}
        onScroll={(e) => {
          if (gutter.current) gutter.current.scrollTop = e.currentTarget.scrollTop;
        }}
      />
    </div>
  );
}
