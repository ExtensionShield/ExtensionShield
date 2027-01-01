"use client";

import { useEffect, useState } from "react";
import { Icon } from "./Icons";
import s from "./CopyCode.module.css";

const LABEL = { idle: "Copy", copied: "Copied", failed: "Select it to copy" };

/** A long code by its first and last characters, with a button that copies all of it. */
export function CopyCode({ value, name }: { value: string; name: string }) {
  const [state, setState] = useState<keyof typeof LABEL>("idle");

  useEffect(() => {
    if (state !== "copied") return;
    const timer = setTimeout(() => setState("idle"), 2000);
    return () => clearTimeout(timer);
  }, [state]);

  async function copy() {
    try {
      await navigator.clipboard.writeText(value);
      setState("copied");
    } catch {
      // The browser said no: show the whole code, to copy by hand.
      setState("failed");
    }
  }

  return (
    <span className={s.copy}>
      <code title={value}>{state === "failed" ? value : `${value.slice(0, 8)}…${value.slice(-8)}`}</code>
      <button type="button" onClick={copy} aria-label={state === "idle" ? `Copy the ${name}` : LABEL[state]}>
        <Icon name={state === "copied" ? "check" : "copy"} size={15} />
        {LABEL[state]}
      </button>
    </span>
  );
}
