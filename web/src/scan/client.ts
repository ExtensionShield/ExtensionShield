/**
 * Browser calls to the scan API, always same-origin under /api. In production
 * the edge sends /api to FastAPI; locally next.config.ts forwards these paths
 * to SCAN_API_ORIGIN. Scans by a visitor signed in on this site carry their
 * access token, so they are recorded in their scan history.
 */
import { authHeader } from "@/auth/token";

export interface Suggestion {
  id: string;
  name: string;
}

const ID = /^[a-p]{32}$/;

/** Already-scanned extensions whose name matches `query` (GET /api/recent). */
export async function searchScanned(query: string, signal: AbortSignal): Promise<Suggestion[]> {
  const res = await fetch(`/api/recent?limit=6&search=${encodeURIComponent(query)}`, { signal, headers: { accept: "application/json" } });
  if (!res.ok) return [];
  const body = (await res.json()) as { recent?: unknown };
  const rows = Array.isArray(body.recent) ? body.recent : [];
  return rows.flatMap((row): Suggestion[] => {
    const r = row as { extension_id?: unknown; extension_name?: unknown };
    const id = typeof r.extension_id === "string" && ID.test(r.extension_id) ? r.extension_id : null;
    const name = typeof r.extension_name === "string" && r.extension_name.trim() ? r.extension_name.trim() : null;
    return id && name ? [{ id, name }] : [];
  });
}

type StartResult =
  | { kind: "ready" }
  | { kind: "running"; attemptId?: string }
  | { kind: "limited"; message: string; today: boolean; signIn: boolean; retryAfterSeconds: number | null; resetAt: string | null }
  | { kind: "failed"; message: string };

const DEFAULT_FAILURE = "The scan could not be started. Please try again in a moment.";
export const DOWN = "We’re down right now. We’ll be back soon.";
const NO_CONNECTION = "Can’t connect. Check your internet and try again.";

/**
 * POST /api/scan/trigger. A report that already exists comes back as "ready" without a new scan.
 * With `again`, a person asks for a new one: the API scans if the report is from an older scanner
 * or the store has a newer version, and answers "ready" if not, which uses up none of the day's scans.
 */
export async function startScan(id: string, { again = false }: { again?: boolean } = {}): Promise<StartResult> {
  let res: Response;
  try {
    res = await fetch("/api/scan/trigger", {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json", ...(await authHeader()) },
      body: JSON.stringify({ url: `https://chromewebstore.google.com/detail/${id}`, ...(again && { refresh_coverage: true }) }),
      signal: AbortSignal.timeout(20_000),
    });
  } catch (e) {
    return { kind: "failed", message: (e as Error)?.name === "TimeoutError" ? DOWN : NO_CONNECTION };
  }
  if (res.status >= 500) return { kind: "failed", message: DOWN };
  const body = (await res.json().catch(() => null)) as { status?: unknown; attempt_id?: unknown; detail?: unknown } | null;
  if (res.status === 429) {
    const detail = typeof body?.detail === "object" && body.detail !== null ? (body.detail as Record<string, unknown>) : {};
    return {
      kind: "limited",
      message: typeof detail.message === "string" ? detail.message : "Too many scans from this connection. Please wait a minute and try again.",
      // No scans left today, or only too many at once. Signing in helps only somebody who isn't signed in.
      today: detail.error_code === "DAILY_DEEP_SCAN_LIMIT",
      signIn: detail.requires_login === true,
      retryAfterSeconds: Number.isInteger(detail.retry_after_seconds) ? (detail.retry_after_seconds as number) : null,
      resetAt: typeof detail.reset_at === "string" ? detail.reset_at : null,
    };
  }
  if (res.ok && body?.status === "completed") return { kind: "ready" };
  if (res.ok && body?.status === "running") {
    return typeof body.attempt_id === "string" ? { kind: "running", attemptId: body.attempt_id } : { kind: "running" };
  }
  // The server says why it will not scan again now.
  if (res.status === 409 && typeof body?.detail === "string") {
    return { kind: "failed", message: body.detail.includes("cooldown") ? "The last try failed. Please try again later." : body.detail };
  }
  if (res.status === 400) return { kind: "failed", message: "That is not a Chrome Web Store extension." };
  return { kind: "failed", message: DEFAULT_FAILURE };
}

type ScanState = { kind: "running" } | { kind: "completed" } | { kind: "failed"; message: string } | { kind: "down" } | { kind: "unknown" };

/** GET /api/scan/status/{id}. The API reports no stages, only running, completed or failed. */
export async function scanState(id: string, signal: AbortSignal, attemptId?: string): Promise<ScanState> {
  const attempt = attemptId ? `?attempt_id=${encodeURIComponent(attemptId)}` : "";
  const res = await fetch(`/api/scan/status/${id}${attempt}`, { signal, cache: "no-store", headers: { accept: "application/json" } });
  if (res.status >= 500) return { kind: "down" };
  if (!res.ok) return { kind: "unknown" };
  const body = (await res.json()) as { status?: unknown; error?: unknown };
  if (body.status === "running") return { kind: "running" };
  if (body.status === "completed") return { kind: "completed" };
  if (body.status === "failed") {
    return { kind: "failed", message: typeof body.error === "string" && body.error ? body.error : "The scan failed." };
  }
  return { kind: "unknown" };
}

/**
 * Re-runs a scan-history row whose saved report can no longer be shown, as the
 * current site does. The API caps and de-duplicates these.
 */
export async function rescanForHistory(id: string): Promise<void> {
  if (!ID.test(id)) return;
  await fetch("/api/scan/trigger", {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json", ...(await authHeader()) },
    body: JSON.stringify({ url: `https://chromewebstore.google.com/detail/_/${id}`, history_refresh: true }),
  });
}
