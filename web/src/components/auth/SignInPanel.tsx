"use client";

import { useState, type FormEvent } from "react";
import { browserClient, callbackUrl, rememberReturnPath } from "@/auth/browser";
import { safeReturnPath } from "@/auth/config";
import styles from "./SignInPanel.module.css";

type Status = { kind: "idle" } | { kind: "busy" } | { kind: "sent"; email: string } | { kind: "error"; message: string };

/**
 * Sign in with Google, GitHub, an emailed link or a password. The session is
 * kept in cookies, so pages rendered on the server know who is signed in.
 * An emailed link also creates the account the first time.
 */
export function SignInPanel({ next, initialError }: { next: string; initialError?: string }) {
  const [status, setStatus] = useState<Status>(initialError ? { kind: "error", message: initialError } : { kind: "idle" });
  const [usePassword, setUsePassword] = useState(false);
  const returnTo = safeReturnPath(next);
  const supabase = browserClient();
  const busy = status.kind === "busy";

  if (!supabase) {
    return <p className={styles.notice} role="status">Sign-in is not available right now. Please try again later.</p>;
  }

  const fail = (message: string) => setStatus({ kind: "error", message });

  const oauth = async (provider: "google" | "github") => {
    setStatus({ kind: "busy" });
    rememberReturnPath(returnTo);
    const { error } = await supabase.auth.signInWithOAuth({
      provider,
      options: {
        redirectTo: callbackUrl(),
        ...(provider === "google" ? { queryParams: { access_type: "offline", prompt: "consent" } } : {}),
      },
    });
    if (error) fail(error.message || "Sign-in failed. Please try again.");
  };

  const emailLink = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const email = String(new FormData(e.currentTarget).get("email") ?? "").trim().toLowerCase();
    if (!email) return fail("Enter your email address.");
    setStatus({ kind: "busy" });
    rememberReturnPath(returnTo);
    const { error } = await supabase.auth.signInWithOtp({ email, options: { emailRedirectTo: callbackUrl() } });
    if (error) return fail(error.message || "Could not send the sign-in link.");
    setStatus({ kind: "sent", email });
  };

  const password = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const form = new FormData(e.currentTarget);
    const email = String(form.get("email") ?? "").trim();
    const secret = String(form.get("password") ?? "");
    if (!email || !secret) return fail("Enter your email address and password.");
    setStatus({ kind: "busy" });
    const { error } = await supabase.auth.signInWithPassword({ email, password: secret });
    if (error) {
      return fail(
        error.message.includes("Email not confirmed")
          ? "Please confirm your email address with the link we sent before signing in."
          : error.message || "Those details did not match an account.",
      );
    }
    window.location.assign(returnTo);
  };

  if (status.kind === "sent") {
    return (
      <div className={styles.sent} role="status">
        <h2 className={styles.sentTitle}>Check your email</h2>
        <p>We sent a sign-in link to {status.email}. Open it in this browser to continue.</p>
        <p className={styles.hint}>Check spam if you don&rsquo;t see it.</p>
      </div>
    );
  }

  return (
    <div className={styles.panel}>
      {status.kind === "error" && (
        <p className={styles.error} role="alert">
          {status.message}
        </p>
      )}
      <div className={styles.providers}>
        <button type="button" className={styles.provider} onClick={() => oauth("google")} disabled={busy}>
          Continue with Google
        </button>
        <button type="button" className={styles.provider} onClick={() => oauth("github")} disabled={busy}>
          Continue with GitHub
        </button>
      </div>
      <p className={styles.divider}>
        <span>or</span>
      </p>
      {usePassword ? (
        <form className={styles.form} onSubmit={password}>
          <label htmlFor="signin-email">Email</label>
          <input id="signin-email" name="email" type="email" autoComplete="email" required />
          <label htmlFor="signin-password">Password</label>
          <input id="signin-password" name="password" type="password" autoComplete="current-password" required />
          <button type="submit" className={styles.submit} disabled={busy}>
            Sign in
          </button>
          <button type="button" className={styles.switch} onClick={() => setUsePassword(false)}>
            Email me a sign-in link instead
          </button>
        </form>
      ) : (
        <form className={styles.form} onSubmit={emailLink}>
          <label htmlFor="signin-email">Email</label>
          <input id="signin-email" name="email" type="email" autoComplete="email" required />
          <button type="submit" className={styles.submit} disabled={busy}>
            Email me a sign-in link
          </button>
          <button type="button" className={styles.switch} onClick={() => setUsePassword(true)}>
            Use a password instead
          </button>
        </form>
      )}
    </div>
  );
}
