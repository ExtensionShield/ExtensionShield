import { cookies } from "next/headers";
import { NextResponse, type NextRequest } from "next/server";
import { RETURN_COOKIE, safeReturnPath, type AuthErrorCode } from "@/auth/config";
import { serverClient } from "@/auth/server";

export const dynamic = "force-dynamic";

function decodeCookie(value: string | undefined): string {
  if (!value) return "/";
  try {
    return decodeURIComponent(value);
  } catch {
    return "/";
  }
}

/**
 * Where Google, GitHub and email links return after sign-in. It exchanges the
 * one-time PKCE code for a session (stored in cookies). The exchange needs the
 * code verifier this browser stored when it started sign-in, so a link started
 * in another browser cannot sign this one in. It then sends the visitor back
 * to the page they started from. Failures go back there too, with
 * ?authError=<code> (AUTH_ERRORS in src/auth/config.ts); the provider's own
 * error text is never passed on.
 */
export async function GET(request: NextRequest) {
  const url = request.nextUrl;
  const store = await cookies();
  const back = safeReturnPath(decodeCookie(store.get(RETURN_COOKIE)?.value));

  const finish = (error?: AuthErrorCode) => {
    // A relative Location: behind the edge Worker, the request's own origin is
    // the app's internal host, not the address the visitor used.
    // `back` is already a normalized same-site path (safeReturnPath).
    const location = error ? `${back}${back.includes("?") ? "&" : "?"}authError=${encodeURIComponent(error)}` : back;
    const response = new NextResponse(null, { status: 303, headers: { Location: location } });
    response.cookies.set(RETURN_COOKIE, "", { path: "/auth", maxAge: 0 });
    response.headers.set("Cache-Control", "private, no-store");
    response.headers.set("Referrer-Policy", "no-referrer");
    response.headers.set("X-Robots-Tag", "noindex");
    return response;
  };

  const providerError = url.searchParams.get("error");
  if (providerError) return finish(providerError === "access_denied" ? "cancelled" : "failed");

  const code = url.searchParams.get("code");
  if (!code) return finish();

  const supabase = await serverClient();
  if (!supabase) return finish("unavailable");

  const { error } = await supabase.auth.exchangeCodeForSession(code);
  if (error) return finish("failed");
  return finish();
}
