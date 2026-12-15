import { cookies, draftMode } from "next/headers";
import { PREVIEW_COOKIE } from "@/content/preview";
import { allowsPreview } from "@/content/preview-host";
import { verifyPreviewToken } from "@/content/preview-token";
import { getContentSource } from "@/content/source";

const PREVIEW_HEADERS = {
  "Cache-Control": "private, no-store",
  "Referrer-Policy": "no-referrer",
  "X-Robots-Tag": "noindex",
};

function unavailable(status: 401 | 503 = 401) {
  return new Response("This preview could not be opened. Try opening it again from Drupal.", {
    status,
    headers: { ...PREVIEW_HEADERS, "Content-Type": "text/plain; charset=utf-8" },
  });
}

/** The browser exchanges a URL fragment so the token stays out of request URLs. */
export function GET(request: Request) {
  if (new URL(request.url).search) return unavailable();
  return new Response(`<!doctype html><html lang="en"><meta charset="utf-8">
<title>Open preview | ExtensionShield</title>
<p id="preview-status" role="status">Opening preview…</p>
<noscript>Enable JavaScript and open the preview again from Drupal.</noscript>
<script src="/_web/open-preview.js" defer></script></html>`, {
    headers: {
      ...PREVIEW_HEADERS,
      "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy": "default-src 'none'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
    },
  });
}

export async function POST(request: Request) {
  if (!allowsPreview(request.headers)) return unavailable();
  const token = request.headers.get("x-preview-token") ?? "";
  const claims = verifyPreviewToken(token, process.env.DRUPAL_PREVIEW_SECRET);
  if (!claims) return unavailable();
  let preview;
  try {
    preview = await getContentSource().getPreview?.(token);
  } catch {
    return unavailable(503);
  }
  if (!preview) return unavailable();
  (await draftMode()).enable();
  (await cookies()).set(PREVIEW_COOKIE, token, {
    httpOnly: true,
    sameSite: "lax",
    secure: new URL(request.url).protocol === "https:",
    path: "/",
    maxAge: Math.max(1, claims.exp - Math.floor(Date.now() / 1000)),
  });
  return Response.json({ path: preview.path }, { headers: PREVIEW_HEADERS });
}
