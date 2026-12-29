"use client";

import { useState, type FormEvent } from "react";
import { browserClient, callbackUrl, rememberReturnPath } from "@/auth/browser";
import { safeReturnPath } from "@/auth/config";
import styles from "./SignInPanel.module.css";

/** On a developer's machine the form is shown even when sign-in is not set up there. */
const LOCAL = process.env.NODE_ENV === "development";
const NOT_SET_UP = "Sign-in isn’t connected in this local preview.";

type Status = { kind: "idle" } | { kind: "busy" } | { kind: "sent"; email: string } | { kind: "error"; message: string };

const GoogleMark = () => (
  <svg viewBox="0 0 24 24" width="18" height="18" aria-hidden="true">
    <path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z" />
    <path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z" />
    <path fill="#FBBC05" d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.93l2.85-2.22.81-.62z" />
    <path fill="#EA4335" d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z" />
  </svg>
);

/**
 * Sign in with Google, an emailed link or a password (the methods enabled in
 * Supabase; GitHub is not). The session is
 * kept in cookies, so pages rendered on the server know who is signed in.
 * An emailed link also creates the account the first time.
 */
export function SignInPanel({ next, initialError }: { next: string; initialError?: string }) {
  const [status, setStatus] = useState<Status>(initialError ? { kind: "error", message: initialError } : { kind: "idle" });
  const [usePassword, setUsePassword] = useState(false);
  const returnTo = safeReturnPath(next);
  const supabase = browserClient();
  const busy = status.kind === "busy";

  if (!supabase && !LOCAL) {
    return <p className={styles.notice} role="status">Sign-in is not available right now. Please try again later.</p>;
  }

  const fail = (message: string) => setStatus({ kind: "error", message });

  const oauth = async (provider: "google") => {
    if (!supabase) return fail(NOT_SET_UP);
    setStatus({ kind: "busy" });
    rememberReturnPath(returnTo);
    const { error } = await supabase.auth.signInWithOAuth({
      provider,
      options: { redirectTo: callbackUrl() },
    });
    if (error) fail(error.message || "Sign-in failed. Please try again.");
  };

  const emailLink = async (e: FormEvent<HTMLFormElement>) => {
    e.preventDefault();
    const email = String(new FormData(e.currentTarget).get("email") ?? "").trim().toLowerCase();
    if (!email) return fail("Enter your email address.");
    if (!supabase) return fail(NOT_SET_UP);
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
    if (!supabase) return fail(NOT_SET_UP);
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
          <GoogleMark />
          Continue with Google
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
            Email me a link instead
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
      <p className={styles.hint}>New here? {usePassword ? "Use Google or an emailed link, and we’ll" : "We’ll"} create your account.</p>
    </div>
  );
}
