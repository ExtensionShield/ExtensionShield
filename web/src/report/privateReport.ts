/**
 * Private reports (builds uploaded before uploads were retired) are served
 * only to their owner, so the server-rendered report page answers 404 for
 * them. The owner's browser holds a sign-in (this site's cookie session, or the
 * one the current site keeps in localStorage until sign-in moves here), which
 * is enough to ask the scan API again as them; see auth/token. Nothing here
 * runs on the server.
 */

/** Report identifiers the scan API accepts: extension IDs, slugs, upload IDs. */
export const REPORT_IDENTIFIER = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;

export const isReportIdentifier = (value: string) => REPORT_IDENTIFIER.test(value) && value.length <= 200;

const REPORTS = "/scan/results/";

/** The report identifier in a /scan/results/<id> path, or null. */
export function reportIdFromPath(pathname: string): string | null {
  if (!pathname.startsWith(REPORTS)) return null;
  let id: string;
  try {
    id = decodeURIComponent(pathname.slice(REPORTS.length).replace(/\/$/, ""));
  } catch {
    return null;
  }
  return isReportIdentifier(id) ? id : null;
}

/** supabase-js v2 keeps the session under sb-<project ref>-auth-token. */
const SESSION_KEY = /^sb-[a-z0-9]+-auth-token$/;

type SessionStore = Pick<Storage, "length" | "key" | "getItem">;

/**
 * The signed-in user's access token, if this browser holds one that is not
 * about to expire. An expired one is not sent: the current site refreshes it
 * the next time one of its pages is open.
 */
export function storedAccessToken(storage: SessionStore, now = Date.now()): string | null {
  for (let i = 0; i < storage.length; i++) {
    const key = storage.key(i);
    if (!key || !SESSION_KEY.test(key)) continue;
    let value: unknown;
    try {
      value = JSON.parse(storage.getItem(key) ?? "null");
    } catch {
      continue;
    }
    const record = value as { currentSession?: unknown } | null;
    const session = (record?.currentSession ?? record) as { access_token?: unknown; expires_at?: unknown } | null;
    const token = session?.access_token;
    if (typeof token !== "string" || !token) continue;
    const expiresAt = Number(session?.expires_at);
    if (Number.isFinite(expiresAt) && expiresAt * 1000 <= now + 30_000) continue;
    return token;
  }
  return null;
}

export type PrivateReportResult = { kind: "report"; body: unknown } | { kind: "older" } | { kind: "none" };

/** Asks the scan API for a report as the signed-in user. */
export async function fetchPrivateReport(id: string, token: string, fetchImpl: typeof fetch = fetch): Promise<PrivateReportResult> {
  const res = await fetchImpl(`/api/scan/results/${encodeURIComponent(id)}`, {
    headers: { accept: "application/json", authorization: `Bearer ${token}`, "X-Prefer-Soft-NotFound": "1" },
    cache: "no-store",
    credentials: "same-origin",
  });
  if (!res.ok || !res.headers.get("content-type")?.includes("application/json")) return { kind: "none" };
  const body = (await res.json()) as { _st?: unknown; rescan_needed?: unknown } | null;
  if (!body || typeof body !== "object") return { kind: "none" };
  if (body._st === "not_found") return body.rescan_needed === true ? { kind: "older" } : { kind: "none" };
  return { kind: "report", body };
}
