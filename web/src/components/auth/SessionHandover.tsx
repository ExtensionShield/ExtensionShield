"use client";

import { useEffect } from "react";
import { browserClient } from "@/auth/browser";

/** The current site keeps its session in localStorage under this key pattern. */
const LEGACY_KEY = /^sb-[a-z0-9]+-auth-token$/;

/**
 * One-time move of a session from the current site's localStorage into
 * cookies, so people who signed in there stay signed in after the switch.
 * The old copy is removed whether or not the move works.
 */
export function SessionHandover() {
  useEffect(() => {
    const supabase = browserClient();
    if (!supabase) return;
    let key: string | null = null;
    try {
      key = Object.keys(window.localStorage).find((k) => LEGACY_KEY.test(k)) ?? null;
    } catch {
      return;
    }
    if (!key) return;
    const raw = window.localStorage.getItem(key);
    window.localStorage.removeItem(key);
    let saved: { access_token?: unknown; refresh_token?: unknown } | null = null;
    try {
      saved = raw ? JSON.parse(raw) : null;
    } catch {
      return;
    }
    const access = typeof saved?.access_token === "string" ? saved.access_token : "";
    const refresh = typeof saved?.refresh_token === "string" ? saved.refresh_token : "";
    if (!access || !refresh) return;
    void (async () => {
      const { data } = await supabase.auth.getSession();
      if (data.session) return;
      const { error } = await supabase.auth.setSession({ access_token: access, refresh_token: refresh });
      if (!error) window.location.reload();
    })();
  }, []);
  return null;
}
