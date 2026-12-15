import { NextResponse, type NextRequest } from "next/server";
import { serverClient } from "@/auth/server";
import { SITE } from "@/lib/site";

export const dynamic = "force-dynamic";

/**
 * True when the browser says the request came from this site's own pages.
 * Origin is compared with the public addresses, not the request's own origin,
 * which behind the edge Worker is the app's internal host.
 */
function fromThisSite(request: NextRequest): boolean {
  const site = request.headers.get("sec-fetch-site");
  if (site) return site === "same-origin";
  const origin = request.headers.get("origin");
  if (!origin) return false;
  const preview = process.env.PREVIEW_HOST?.trim();
  const allowed = [SITE, ...(preview ? [`https://${preview}`] : [])];
  if (process.env.NODE_ENV !== "production") allowed.push(request.nextUrl.origin);
  return allowed.includes(origin);
}

/**
 * Signs out (clearing the session cookies) and returns home. POST only, and
 * only from this site's own pages, so another site cannot sign anyone out.
 */
export async function POST(request: NextRequest) {
  if (!fromThisSite(request)) return new NextResponse("Forbidden", { status: 403 });
  const supabase = await serverClient();
  if (supabase) await supabase.auth.signOut({ scope: "local" });
  const response = new NextResponse(null, { status: 303, headers: { Location: "/", "Cache-Control": "private, no-store" } });
  return response;
}
