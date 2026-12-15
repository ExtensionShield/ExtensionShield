import type { EmailOtpType } from "@supabase/supabase-js";
import { cookies } from "next/headers";
import { NextResponse, type NextRequest } from "next/server";
import { RETURN_COOKIE, safeReturnPath } from "@/auth/config";
import { serverClient } from "@/auth/server";

export const dynamic = "force-dynamic";

const OTP_TYPES: EmailOtpType[] = ["signup", "invite", "magiclink", "recovery", "email_change", "email"];

/**
 * Where Google, GitHub and email links return after sign-in. It exchanges the
 * one-time code for a session (stored in cookies), then sends the visitor back
 * to the page they started from. Failures go back there too, with
 * ?authError=<message>, as on the current site.
 */
export async function GET(request: NextRequest) {
  const url = request.nextUrl;
  const store = await cookies();
  const back = safeReturnPath(store.get(RETURN_COOKIE)?.value ? decodeURIComponent(store.get(RETURN_COOKIE)!.value) : "/");

  const finish = (error?: string) => {
    const target = new URL(back, url.origin);
    if (error) target.searchParams.set("authError", error);
    const response = NextResponse.redirect(target, 303);
    response.cookies.set(RETURN_COOKIE, "", { path: "/auth", maxAge: 0 });
    response.headers.set("Cache-Control", "private, no-store");
    response.headers.set("Referrer-Policy", "no-referrer");
    response.headers.set("X-Robots-Tag", "noindex");
    return response;
  };

  const providerError = url.searchParams.get("error_description") || url.searchParams.get("error");
  if (providerError) return finish(providerError);

  const code = url.searchParams.get("code");
  const tokenHash = url.searchParams.get("token_hash");
  const type = url.searchParams.get("type") as EmailOtpType | null;
  if (!code && !tokenHash) return finish();

  const supabase = await serverClient();
  if (!supabase) return finish("Sign-in is not available right now.");

  if (code) {
    const { error } = await supabase.auth.exchangeCodeForSession(code);
    if (error) {
      return finish(
        "Sign-in couldn't be completed. The link may have expired or was opened in a different browser. Please try again.",
      );
    }
    return finish();
  }

  if (!type || !OTP_TYPES.includes(type)) return finish("That sign-in link is not valid.");
  const { error } = await supabase.auth.verifyOtp({ token_hash: tokenHash!, type });
  return error ? finish("That sign-in link has expired. Please request a new one.") : finish();
}
