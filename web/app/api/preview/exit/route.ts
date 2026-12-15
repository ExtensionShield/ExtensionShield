import { cookies, draftMode } from "next/headers";
import { PREVIEW_COOKIE } from "@/content/preview";

/** Leaves preview and goes back to the published page. */
export async function GET(request: Request) {
  (await draftMode()).disable();
  (await cookies()).delete(PREVIEW_COOKIE);
  const path = new URL(request.url).searchParams.get("path") ?? "/";
  const safe = /^\/(?!\/)[\w\-/]*$/.test(path) ? path : "/";
  return new Response(null, {
    status: 307,
    headers: { Location: safe, "Cache-Control": "private, no-store", "Referrer-Policy": "no-referrer", "X-Robots-Tag": "noindex" },
  });
}
