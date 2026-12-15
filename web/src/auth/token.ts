"use client";

import { storedAccessToken } from "@/report/privateReport";
import { browserClient } from "./browser";

/**
 * The signed-in user's access token for calls to the scan API: the cookie
 * session this site keeps, else (with `legacy`) the session the current site
 * keeps in localStorage, which is where it lives until sign-in moves here.
 */
export async function accessToken({ legacy = false }: { legacy?: boolean } = {}): Promise<string | null> {
  const supabase = browserClient();
  if (supabase) {
    try {
      const { data } = await supabase.auth.getSession();
      if (data.session?.access_token) return data.session.access_token;
    } catch {
      // Fall through to the stored session.
    }
  }
  if (!legacy) return null;
  try {
    return storedAccessToken(window.localStorage);
  } catch {
    return null;
  }
}

/**
 * An Authorization header for the scan API when someone is signed in on this
 * site. The current site's stored session is not used, so scans started here
 * behave as before until sign-in moves here.
 */
export async function authHeader(): Promise<Record<string, string>> {
  const token = await accessToken();
  return token ? { authorization: `Bearer ${token}` } : {};
}
