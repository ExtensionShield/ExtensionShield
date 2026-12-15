import { NextResponse, type NextRequest } from "next/server";
import { serverClient } from "@/auth/server";

export const dynamic = "force-dynamic";

/** Signs out (clearing the session cookies) and returns home. POST only, so a link or prefetch cannot sign anyone out. */
export async function POST(request: NextRequest) {
  const supabase = await serverClient();
  if (supabase) await supabase.auth.signOut({ scope: "local" });
  const response = NextResponse.redirect(new URL("/", request.nextUrl.origin), 303);
  response.headers.set("Cache-Control", "private, no-store");
  return response;
}
