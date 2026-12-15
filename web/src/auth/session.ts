import "server-only";
import type { User } from "@supabase/supabase-js";
import { serverClient } from "./server";

/**
 * The signed-in user, checked with Supabase, and their access token for calls
 * to the scan API; null when nobody is signed in.
 */
export async function signedIn(): Promise<{ user: User; token: string } | null> {
  const supabase = await serverClient();
  if (!supabase) return null;
  const { data, error } = await supabase.auth.getUser();
  if (error || !data.user) return null;
  const { data: session } = await supabase.auth.getSession();
  const token = session.session?.access_token;
  return token ? { user: data.user, token } : null;
}
