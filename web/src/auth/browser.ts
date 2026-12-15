"use client";

import { createBrowserClient } from "@supabase/ssr";
import type { SupabaseClient } from "@supabase/supabase-js";
import {
  authConfigured,
  CALLBACK_PATH,
  RETURN_COOKIE,
  RETURN_COOKIE_MAX_AGE,
  safeReturnPath,
  sessionCookieOptions,
  supabaseAnonKey,
  supabaseUrl,
} from "./config";

let client: SupabaseClient | null = null;

/** The browser's Supabase client. Its session lives in cookies the server can read. */
export function browserClient(): SupabaseClient | null {
  if (!authConfigured) return null;
  client ??= createBrowserClient(supabaseUrl, supabaseAnonKey, { cookieOptions: sessionCookieOptions });
  return client;
}

/** Remember where to return after an OAuth or email round trip. */
export function rememberReturnPath(path: string): void {
  const secure = window.location.protocol === "https:" ? "; Secure" : "";
  document.cookie = `${RETURN_COOKIE}=${encodeURIComponent(safeReturnPath(path))}; Path=/auth; Max-Age=${RETURN_COOKIE_MAX_AGE}; SameSite=Lax${secure}`;
}

export const callbackUrl = (): string => `${window.location.origin}${CALLBACK_PATH}`;
