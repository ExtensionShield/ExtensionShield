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

const BASE = "https://extensionshield.com";

/**
 * A same-site path to return to, or "/". The path is resolved the way a
 * browser would resolve it (so "/.//x", "/a/..//x" and "/%2e//x" cannot turn
 * into "//x"), then refused if it leaves the site or loops back into the
 * sign-in pages. The result is safe to use as a relative Location.
 */
export function safeReturnPath(value: string | null | undefined): string {
  if (!value) return "/";
  const raw = value.trim().replace(/\\/g, "/");
  if (!raw || /[\u0000-\u001f\u007f]/.test(raw)) return "/";
  if (!raw.startsWith("/") || raw.startsWith("//")) return "/";
  let url: URL;
  try {
    url = new URL(raw, BASE);
  } catch {
    return "/";
  }
  if (url.origin !== BASE || url.pathname.startsWith("//")) return "/";
  if (url.pathname === "/auth" || url.pathname.startsWith("/auth/")) return "/";
  return url.pathname + url.search + url.hash;
}

/**
 * Sign-in errors travel in ?authError= as a code; the page shows only these
 * fixed messages, so a crafted link cannot put its own text on the sign-in page.
 */
export const AUTH_ERRORS = {
  cancelled: "Sign-in was cancelled.",
  failed: "Sign-in couldn't be completed. The link may have expired or was opened in a different browser. Please try again.",
  unavailable: "Sign-in is not available right now.",
} as const;

export type AuthErrorCode = keyof typeof AUTH_ERRORS;

export const authErrorMessage = (code: string | undefined): string | undefined =>
  // Object.hasOwn: "__proto__", "toString" and the like are not codes.
  code ? (Object.hasOwn(AUTH_ERRORS, code) ? AUTH_ERRORS[code as AuthErrorCode] : AUTH_ERRORS.failed) : undefined;
