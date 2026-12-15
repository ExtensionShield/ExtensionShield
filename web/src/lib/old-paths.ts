import { isReportIdentifier } from "@/report/privateReport";

/**
 * Addresses the current site answered with in-app redirects. Reports move
 * permanently (301); the history aliases point at a noindex page, so they are
 * temporary (307) and stay out of the public routing manifest.
 */
export function moved(location: string, status: 301 | 307): Response {
  return new Response(null, {
    status,
    headers: { Location: location, "Cache-Control": status === 301 ? "public, max-age=3600" : "private, no-store" },
  });
}

/** /scan/<segment>/<id> for a valid report identifier, else /scan. */
export function scanPath(segment: "results" | "progress", raw: string): string {
  let id = raw;
  try {
    id = decodeURIComponent(raw);
  } catch {
    return "/scan";
  }
  return isReportIdentifier(id) ? `/scan/${segment}/${id}` : "/scan";
}

export type IdParams = { params: Promise<{ id: string }> };
