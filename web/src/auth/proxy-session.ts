import { createServerClient } from "@supabase/ssr";
import { NextResponse, type NextRequest } from "next/server";
import { authConfigured, sessionCookieOptions, supabaseAnonKey, supabaseUrl } from "./config";

/** Supabase's session cookies are named sb-<project>-auth-token, possibly split into .0, .1, ... */
export const hasSessionCookie = (request: NextRequest): boolean =>
  request.cookies.getAll().some((c) => c.name.startsWith("sb-") && c.name.includes("-auth-token"));

/**
 * Refreshes an expiring session before the page renders, so server components
 * see a valid one, and writes the new cookies to both the request and the
 * response. Visitors without a session cookie are not touched, so public pages
 * stay cacheable for them.
 */
export async function refreshSession(
  request: NextRequest,
  response: NextResponse,
  requestHeaders: Record<string, string> = {},
): Promise<NextResponse> {
  if (!authConfigured || !hasSessionCookie(request)) return response;
  let out = response;
  const supabase = createServerClient(supabaseUrl, supabaseAnonKey, {
    cookieOptions: sessionCookieOptions,
    cookies: {
      getAll: () => request.cookies.getAll(),
      setAll: (list) => {
        for (const { name, value } of list) request.cookies.set(name, value);
        const headers = new Headers(request.headers);
        for (const [key, value] of Object.entries(requestHeaders)) headers.set(key, value);
        out = NextResponse.next({ request: { headers } });
        for (const [key, value] of response.headers) out.headers.set(key, value);
        for (const { name, value, options } of list) out.cookies.set(name, value, options);
      },
    },
  });
  await supabase.auth.getUser();
  // A signed-in response is personal: never store it in a shared cache.
  out.headers.set("Cache-Control", "private, no-store");
  return out;
}
