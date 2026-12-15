"use client";

import { useState } from "react";
import { browserClient } from "@/auth/browser";
import a from "./Account.module.css";

/**
 * The community contributor opt-in, kept in the user's Supabase metadata
 * (is_contributor), as on the current site.
 */
export function ContributorSwitch({ initial }: { initial: boolean }) {
  const [on, setOn] = useState(initial);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const toggle = async () => {
    const supabase = browserClient();
    if (!supabase || saving) return;
    const next = !on;
    setOn(next);
    setSaving(true);
    setError(null);
    const { error: failed } = await supabase.auth.updateUser({ data: { is_contributor: next } });
    if (failed) {
      setOn(!next);
      setError("Couldn't save that change. Please try again.");
    }
    setSaving(false);
  };

  return (
    <div className={a.setting}>
      <div>
        <span className={a.label} id="contributor-label">
          Community contributor
        </span>
        <p>
          When on, you appear on the community leaderboard and can review flagged findings. Points and verified-review
          badges roll out with our karma-on-verify system.
        </p>
        {error && (
          <p className={a.error} role="alert">
            {error}
          </p>
        )}
      </div>
      <button
        type="button"
        role="switch"
        aria-checked={on}
        aria-labelledby="contributor-label"
        className={a.switch}
        onClick={toggle}
        disabled={saving}
      />
    </div>
  );
}
