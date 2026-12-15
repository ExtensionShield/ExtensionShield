import "server-only";
import { createServerClient } from "@supabase/ssr";
import type { SupabaseClient, User } from "@supabase/supabase-js";
import { cookies } from "next/headers";
import { authConfigured, sessionCookieOptions, supabaseAnonKey, supabaseUrl } from "./config";

/**
 * A Supabase client for a server component, route handler or server action,
 * reading the session from the request's cookies. Server components cannot set
 * cookies; the proxy refreshes the session before they run.
 */
export async function serverClient(): Promise<SupabaseClient | null> {
  if (!authConfigured) return null;
  const store = await cookies();
  return createServerClient(supabaseUrl, supabaseAnonKey, {
    cookieOptions: sessionCookieOptions,
    cookies: {
      getAll: () => store.getAll(),
      setAll: (list) => {
        try {
          for (const { name, value, options } of list) store.set(name, value, options);
        } catch {
          // Called from a server component: the proxy has already refreshed the session.
        }
      },
    },
  });
}

/** The signed-in user, checked with Supabase, or null. */
export async function currentUser(): Promise<User | null> {
  const supabase = await serverClient();
  if (!supabase) return null;
  const { data, error } = await supabase.auth.getUser();
  return error ? null : data.user;
}
