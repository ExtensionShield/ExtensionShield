"use client";

import { useEffect, useId, useRef, useState, type FormEvent, type KeyboardEvent as ReactKeyboardEvent } from "react";
import { useRouter } from "next/navigation";
import { extensionIdFrom } from "@/lib/extension-id";
import { searchScanned, type Suggestion } from "@/scan/client";
import { ExtensionIcon } from "@/components/report/ExtensionIcon";
import styles from "./ScanBox.module.css";

/**
 * The scan field on /scan: the homepage's white dock, with a Scan button. Without
 * JavaScript it is a plain GET form to /scan?url=…; with it, a link that is
 * not valid gets a short hint after a pause in typing, "/" jumps to the field,
 * and the button shows a loading state on submit. With `search`, typing a name
 * also lists extensions that already have a report (a combobox; arrow keys
 * move, Enter opens, Escape closes). Label, placeholder and button text come
 * from the caller; the short status messages below are interface strings.
 */

/** Text that is a link attempt rather than a name to search for. */
const looksLikeLink = (value: string) => /[/.:]/.test(value);

export function ScanBox({ label, placeholder, submitLabel, search = false, initialValue = "" }: {
  label: string;
  placeholder: string;
  submitLabel: string;
  /** List already-scanned extensions whose name matches what is typed. */
  search?: boolean;
  initialValue?: string;
}) {
  const hintId = useId();
  const listId = useId();
  const router = useRouter();
  const input = useRef<HTMLInputElement>(null);
  const [value, setValue] = useState(initialValue);
  const [suggestions, setSuggestions] = useState<{ query: string; items: Suggestion[] }>({ query: "", items: [] });
  const [active, setActive] = useState(-1);
  const [listOpen, setListOpen] = useState(false);
  // The value the "not valid" hint was last checked against.
  const [checkedValue, setCheckedValue] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const id = extensionIdFrom(value);
  const query = value.trim();
  const searching = search && id === undefined && query.length >= 2 && !looksLikeLink(query);
  const state = id
    ? "valid"
    : searching
      ? "search"
      : id === undefined && checkedValue === value ? "invalid" : "idle";
  const items = searching && suggestions.query === query ? suggestions.items : [];
  const expanded = listOpen && items.length > 0;

  useEffect(() => {
    // "/" jumps to the field from anywhere that is not already a text field.
    const onKey = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement | null;
      if (e.key !== "/" || e.metaKey || e.ctrlKey || e.altKey) return;
      if (t && (t.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName))) return;
      e.preventDefault();
      input.current?.focus();
    };
    document.addEventListener("keydown", onKey);
    // Coming back with the browser's back button must not leave it spinning.
    const onShow = () => setBusy(false);
    window.addEventListener("pageshow", onShow);
    return () => {
      document.removeEventListener("keydown", onKey);
      window.removeEventListener("pageshow", onShow);
    };
  }, []);

  // Show the "not valid" hint only after a short pause in typing.
  useEffect(() => {
    if (!value.trim()) return;
    const t = setTimeout(() => setCheckedValue(value), 450);
    return () => clearTimeout(t);
  }, [value]);

  // Names are looked up after a short pause; a newer query cancels the older request.
  useEffect(() => {
    if (!searching) return;
    const controller = new AbortController();
    const t = setTimeout(() => {
      searchScanned(query, controller.signal)
        .then((found) => {
          setSuggestions({ query, items: found });
          setActive(-1);
          setListOpen(true);
        })
        .catch(() => {});
    }, 200);
    return () => {
      clearTimeout(t);
      controller.abort();
    };
  }, [searching, query]);

  const open = (s: Suggestion) => {
    setListOpen(false);
    setBusy(true);
    router.push(`/scan/results/${s.id}`);
  };

  const onKeyDown = (e: ReactKeyboardEvent<HTMLInputElement>) => {
    if (!items.length) return;
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      setListOpen(true);
      const step = e.key === "ArrowDown" ? 1 : -1;
      // -1 is the field itself; moving past either end wraps through it.
      setActive((i) => {
        const next = i + step;
        return next >= items.length ? -1 : next < -1 ? items.length - 1 : next;
      });
    } else if (e.key === "Escape" && expanded) {
      e.preventDefault();
      setListOpen(false);
      setActive(-1);
    } else if (e.key === "Enter" && expanded && active >= 0) {
      e.preventDefault();
      open(items[active]!);
    }
  };

  const submit = (e: FormEvent<HTMLFormElement>) => {
    if (searching && items.length === 1) {
      e.preventDefault();
      open(items[0]!);
      return;
    }
    if (!id) {
      e.preventDefault();
      setCheckedValue(value);
      input.current?.focus();
      return;
    }
    setBusy(true);
  };

  return (
    <form className={styles.box} action="/scan" method="get" role="search" aria-label={label} onSubmit={submit} data-state={state}>
      <label className={styles.label} htmlFor="scan-input">{label}</label>
      <div className={styles.field}>
        <input
          ref={input}
          id="scan-input"
          name="url"
          type="text"
          inputMode="url"
          autoComplete="off"
          autoCapitalize="off"
          spellCheck={false}
          required
          placeholder={placeholder}
          aria-describedby={hintId}
          aria-invalid={state === "invalid" || undefined}
          {...(search && {
            role: "combobox",
            "aria-autocomplete": "list" as const,
            "aria-expanded": expanded,
            "aria-controls": listId,
            "aria-activedescendant": expanded && active >= 0 ? `${listId}-${active}` : undefined,
            onKeyDown,
            onBlur: () => setListOpen(false),
            onFocus: () => setListOpen(true),
          })}
          value={value}
          onChange={(e) => {
            setValue(e.target.value);
            setListOpen(true);
          }}
        />
        <button type="submit" className={styles.submit} aria-busy={busy || undefined} disabled={busy}>
          {busy ? <span className={styles.spinner} aria-hidden="true" /> : (
            <svg aria-hidden="true" viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <path d="M4 8.5V6a2 2 0 0 1 2-2h2.5M15.5 4H18a2 2 0 0 1 2 2v2.5M20 15.5V18a2 2 0 0 1-2 2h-2.5M8.5 20H6a2 2 0 0 1-2-2v-2.5" />
              <path className={styles.line} d="M7.5 12h9" />
            </svg>
          )}
          <span>{busy ? "Starting…" : submitLabel}</span>
        </button>
      </div>
      {search && (
        <ul id={listId} role="listbox" aria-label="Extensions with a report" className={styles.list} hidden={!expanded}>
          {items.map((s, i) => (
            <li
              key={s.id}
              id={`${listId}-${i}`}
              role="option"
              aria-selected={i === active}
              className={styles.option}
              // mousedown, not click: the input's blur would close the list first.
              onMouseDown={(e) => {
                e.preventDefault();
                open(s);
              }}
            >
              <ExtensionIcon src={`/api/scan/icon/${s.id}`} className={styles.icon} />
              <span className={styles.name}>{s.name}</span>
            </li>
          ))}
        </ul>
      )}
      <p id={hintId} className={styles.hint} aria-live="polite">
        {/* The page already explains a link it was opened with. */}
        {state === "invalid" && value !== initialValue && "Use a Chrome Web Store link, or a 32-letter extension ID (letters a to p)."}
        {state === "search" && (items.length
          ? `${items.length} ${items.length === 1 ? "extension has" : "extensions have"} a report. Use the arrow keys to choose one.`
          : suggestions.query === query ? "No report for that name yet. Paste its Chrome Web Store link to scan it." : "Looking for reports…")}
      </p>
    </form>
  );
}
