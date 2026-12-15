import { NextResponse, type NextRequest } from "next/server";
import { serverClient } from "@/auth/server";

export const dynamic = "force-dynamic";

/** True when the browser says the request came from this site's own pages. */
function fromThisSite(request: NextRequest): boolean {
  const site = request.headers.get("sec-fetch-site");
  if (site) return site === "same-origin";
  const origin = request.headers.get("origin");
  return origin !== null && origin === request.nextUrl.origin;
}

/**
 * Signs out (clearing the session cookies) and returns home. POST only, and
 * only from this site's own pages, so another site cannot sign anyone out.
 */
export async function POST(request: NextRequest) {
  if (!fromThisSite(request)) return new NextResponse("Forbidden", { status: 403 });
  const supabase = await serverClient();
  if (supabase) await supabase.auth.signOut({ scope: "local" });
  const response = NextResponse.redirect(new URL("/", request.nextUrl.origin), 303);
  response.headers.set("Cache-Control", "private, no-store");
  return response;
}
