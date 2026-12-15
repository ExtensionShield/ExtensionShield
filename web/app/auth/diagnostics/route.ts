import { GONE_HTML } from "../../../edge/router";

/** The current site's sign-in debugging page is not carried over. */
export function GET() {
  return new Response(GONE_HTML, {
    status: 410,
    headers: { "Content-Type": "text/html; charset=utf-8", "X-Robots-Tag": "noindex" },
  });
}
