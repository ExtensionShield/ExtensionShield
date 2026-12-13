import React, { useState } from "react";
import "./ResultFeedback.scss";

/**
 * ResultFeedback - Minimal per-scan feedback (top-right of extension card)
 * "Helpful" signal + thumbs up/down icons. Negative feedback expands as popover.
 */

const FEEDBACK_REASONS = [
  { value: "false_positive", label: "False positive" },
  { value: "false_negative", label: "False negative" },
  // The API keeps the reason value "score_off" for this choice.
  { value: "score_off", label: "Verdict seems wrong" },
  { value: "unclear", label: "Results unclear" },
  { value: "other", label: "Other" },
];

const EXPECTED_VERDICTS = ["Allow", "Needs review", "Block"];

const ResultFeedback = ({ scanId }) => {
  const [state, setState] = useState("initial");
  const [reason, setReason] = useState(null);
  const [expectedVerdict, setExpectedVerdict] = useState(null);
  const [comment, setComment] = useState("");
  // Only the setter is used (cleared/!set during submit flow); the message is
  // not currently surfaced in the UI.
  const [, setErrorMessage] = useState("");

  const baseURL = import.meta.env.VITE_API_URL || "";

  const submitFeedback = async (isHelpful, feedbackReason = null) => {
    setState("submitting");
    setErrorMessage("");

    const payload = {
      scan_id: scanId,
      helpful: isHelpful,
    };
    if (!isHelpful && feedbackReason) {
      payload.reason = feedbackReason;
      // The API has no verdict field, so the expected verdict goes in the comment.
      if (feedbackReason === "score_off" && expectedVerdict) payload.comment = `Expected verdict: ${expectedVerdict}`;
      if (feedbackReason === "other" && comment.trim()) payload.comment = comment.trim().slice(0, 280);
    }

    try {
      const res = await fetch(`${baseURL}/api/feedback`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (res.ok) setState("success");
      else {
        const data = await res.json().catch(() => ({}));
        setErrorMessage(data.detail || "Failed to submit");
        setState("error");
      }
    } catch {
      setErrorMessage("Network error");
      setState("error");
    }
  };

  const handleThumbsUp = () => submitFeedback(true);
  const handleThumbsDown = () => setState("expanded");
  const handleSubmitNegative = () => {
    if (!reason) return;
    submitFeedback(false, reason);
  };
  const handleReset = () => {
    setState("initial");
    setReason(null);
    setExpectedVerdict(null);
    setComment("");
    setErrorMessage("");
  };

  // Success — minimal check
  if (state === "success") {
    return (
      <div className="result-feedback result-feedback--compact result-feedback--success">
        <span className="result-feedback__check">✓</span>
        <span className="result-feedback__thanks">Thanks</span>
      </div>
    );
  }

  // Error — minimal retry
  if (state === "error") {
    return (
      <div className="result-feedback result-feedback--compact result-feedback--error">
        <button type="button" className="result-feedback__retry-btn" onClick={handleReset}>
          Try again
        </button>
      </div>
    );
  }

  // Submitting
  if (state === "submitting") {
    return (
      <div className="result-feedback result-feedback--compact result-feedback--submitting">
        <span className="result-feedback__spinner" />
      </div>
    );
  }

  // Expanded — popover
  if (state === "expanded") {
    return (
      <div className="result-feedback result-feedback--compact">
        <div className="result-feedback__row">
          <span className="result-feedback__signal">Helpful</span>
          <span className="result-feedback__icons">
            <button type="button" className="result-feedback__circle" onClick={handleReset} title="Cancel">✕</button>
          </span>
        </div>
        <div className="result-feedback__popover">
          <span className="result-feedback__popover-title">What went wrong?</span>
          <div className="result-feedback__reasons">
            {FEEDBACK_REASONS.map((r) => (
              <label key={r.value} className="result-feedback__reason">
                <input
                  type="radio"
                  name="feedback-reason"
                  value={r.value}
                  checked={reason === r.value}
                  onChange={() => setReason(r.value)}
                />
                <span>{r.label}</span>
              </label>
            ))}
          </div>
          {reason === "score_off" && (
            <fieldset className="result-feedback__expected">
              <legend>Expected verdict</legend>
              <div className="result-feedback__reasons">
                {EXPECTED_VERDICTS.map((v) => (
                  <label key={v} className="result-feedback__reason">
                    <input
                      type="radio"
                      name="feedback-expected-verdict"
                      value={v}
                      checked={expectedVerdict === v}
                      onChange={() => setExpectedVerdict(v)}
                    />
                    <span>{v}</span>
                  </label>
                ))}
              </div>
            </fieldset>
          )}
          {reason === "other" && (
            <textarea
              value={comment}
              onChange={(e) => setComment(e.target.value)}
              placeholder="Optional, max 280 chars"
              maxLength={280}
              rows={2}
              className="result-feedback__textarea"
            />
          )}
          <div className="result-feedback__popover-actions">
            <button type="button" className="result-feedback__popover-btn" onClick={handleReset}>Cancel</button>
            <button type="button" className="result-feedback__popover-btn result-feedback__popover-btn--primary" onClick={handleSubmitNegative} disabled={!reason}>Submit</button>
          </div>
        </div>
      </div>
    );
  }

  // Initial — minimal: Helpful + ↑ ↓
  return (
    <div className="result-feedback result-feedback--compact">
      <div className="result-feedback__row">
        <span className="result-feedback__signal">Helpful</span>
        <span className="result-feedback__icons">
          <button type="button" className="result-feedback__circle" onClick={handleThumbsUp} title="Yes, helpful">👍</button>
          <button type="button" className="result-feedback__circle" onClick={handleThumbsDown} title="No, not helpful">👎</button>
        </span>
      </div>
    </div>
  );
};

export default ResultFeedback;
