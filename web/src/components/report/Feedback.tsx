"use client";

import { useState } from "react";
import { Icon } from "./Icons";

/**
 * "Was this report helpful?": POST /api/feedback, the endpoint the current
 * site uses. A "no" asks what went wrong. The current site's "Score seems
 * wrong" reason is left out: reports no longer show a score.
 */
const REASONS = [
  { value: "false_positive", label: "False positive" },
  { value: "false_negative", label: "False negative" },
  { value: "unclear", label: "Results unclear" },
  { value: "other", label: "Other" },
] as const;

type State = "initial" | "expanded" | "submitting" | "success" | "error";

export function Feedback({ scanId, className }: { scanId: string; className?: string }) {
  const [state, setState] = useState<State>("initial");
  const [reason, setReason] = useState<string | null>(null);
  const [comment, setComment] = useState("");

  const submit = async (helpful: boolean) => {
    setState("submitting");
    const payload: Record<string, unknown> = { scan_id: scanId, helpful };
    if (!helpful && reason) {
      payload.reason = reason;
      if (reason === "other" && comment.trim()) payload.comment = comment.trim().slice(0, 280);
    }
    try {
      const res = await fetch("/api/feedback", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload),
      });
      setState(res.ok ? "success" : "error");
    } catch {
      setState("error");
    }
  };

  const reset = () => {
    setState("initial");
    setReason(null);
    setComment("");
  };

  return (
    <div className={className} data-state={state}>
      {state === "success" && <p role="status">Thanks for the feedback.</p>}
      {state === "error" && (
        <p role="alert">
          Feedback could not be sent. <button type="button" onClick={reset}>Try again</button>
        </p>
      )}
      {state === "submitting" && <p role="status">Sending…</p>}
      {(state === "initial" || state === "expanded") && (
        <>
          <p data-feedback-row>
            <span>Was this report helpful?</span>
            <button type="button" aria-label="Yes, helpful" onClick={() => void submit(true)} disabled={state === "expanded"}>
              <Icon name="thumbUp" size={16} />
            </button>
            <button type="button" aria-label="No, not helpful" aria-expanded={state === "expanded"} onClick={() => (state === "expanded" ? reset() : setState("expanded"))}>
              <Icon name="thumbDown" size={16} />
            </button>
          </p>
          {state === "expanded" && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (reason) void submit(false);
              }}
            >
              <fieldset>
                <legend>What went wrong?</legend>
                {REASONS.map((r) => (
                  <label key={r.value}>
                    <input type="radio" name="feedback-reason" value={r.value} checked={reason === r.value} onChange={() => setReason(r.value)} />
                    {r.label}
                  </label>
                ))}
              </fieldset>
              {reason === "other" && (
                <label data-feedback-comment>
                  <span>Tell us more (optional, up to 280 characters)</span>
                  <textarea value={comment} onChange={(e) => setComment(e.target.value)} maxLength={280} rows={2} />
                </label>
              )}
              <p data-feedback-actions>
                <button type="button" onClick={reset}>Cancel</button>
                <button type="submit" disabled={!reason}>Send</button>
              </p>
            </form>
          )}
        </>
      )}
    </div>
  );
}
