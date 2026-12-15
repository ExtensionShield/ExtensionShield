/**
 * Sign-in settings shared by the browser, the server and the proxy.
 *
 * The Supabase project URL and anon key are public values (the browser needs
 * them), so they are NEXT_PUBLIC_ variables. Without them sign-in stays off and
 * every page renders signed out.
 */
export const supabaseUrl = (process.env.NEXT_PUBLIC_SUPABASE_URL ?? "").trim();
export const supabaseAnonKey = (process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY ?? "").trim();
export const authConfigured = Boolean(supabaseUrl && supabaseAnonKey);

/**
 * Where to go after sign-in, kept in a short-lived cookie instead of the
 * callback URL, so the callback URL stays exactly /auth/callback, the address
 * already on Supabase's redirect list.
 */
export const RETURN_COOKIE = "es_auth_next";
export const RETURN_COOKIE_MAX_AGE = 10 * 60;

export const CALLBACK_PATH = "/auth/callback";

/** Session cookies are Secure in production; local http testing needs them without it. */
export const sessionCookieOptions = {
  secure: process.env.NODE_ENV === "production",
  sameSite: "lax" as const,
  path: "/",
};

/**
 * A same-site path to return to, or "/". Refuses anything that could leave the
 * site or loop back into the sign-in pages (the same rules as the current
 * site's validateReturnTo, plus the new /auth pages).
 */
export function safeReturnPath(value: string | null | undefined): string {
  if (!value) return "/";
  let path = value.trim();
  if (!path || /[\u0000-\u001f\u007f]/.test(path)) return "/";
  path = path.replace(/\\/g, "/");
  if (!path.startsWith("/") || path.startsWith("//")) return "/";
  if (path === "/auth" || path.startsWith("/auth/") || path.startsWith("/auth?")) return "/";
  return path;
}
