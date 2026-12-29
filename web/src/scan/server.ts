import "server-only";
import { unstable_cache } from "next/cache";
import { cache } from "react";
import { buildReportLead } from "@/report/model/reportLead";
import { COVERAGE_LABEL, LEVEL_LABEL, type Coverage, type Dimension, type Level, type Verdict } from "@/report/model/decisionTable";
import { isReportIdentifier } from "@/report/privateReport";
import { buildReportView, type ReportPageView } from "@/report/view";
import { listVersion, noteReport } from "./recent-version";

/**
 * Server-side reads from the scan API (FastAPI). SCAN_API_ORIGIN is its
 * origin, e.g. http://127.0.0.1:8007 locally or the API's private address in
 * production. Reports are read without credentials: the page shows public
 * reports only, as an anonymous visitor would see them. A private report's
 * owner sees it through the 404 page (components/report/PrivateReport). Scan
 * history is the one read made as the signed-in user.
 */
function origin(): string {
  const value = process.env.SCAN_API_ORIGIN?.trim();
  if (!value) throw new Error("SCAN_API_ORIGIN is not set");
  const url = new URL(value);
  if (url.protocol !== "http:" && url.protocol !== "https:") throw new Error("SCAN_API_ORIGIN must be an http(s) origin");
  return url.origin;
}

export const isExtensionId = (value: string) => /^[a-p]{32}$/.test(value);

type ReportResult =
  | { kind: "report"; report: ReportPageView }
  /** The API holds no served report. `rescan`: it has one it no longer serves. */
  | { kind: "missing"; rescan: boolean; running: boolean }
  | { kind: "error" };

async function getJson(path: string, headers: Record<string, string> = {}, timeoutMs = 10_000): Promise<{ status: number; body: unknown }> {
  const res = await fetch(`${origin()}${path}`, {
    headers: { accept: "application/json", ...headers },
    cache: "no-store",
    signal: AbortSignal.timeout(timeoutMs),
  });
  const body: unknown = res.headers.get("content-type")?.includes("application/json") ? await res.json() : null;
  return { status: res.status, body };
}

async function isRunning(id: string): Promise<boolean> {
  if (!isExtensionId(id)) return false;
  const { status, body } = await getJson(`/api/scan/status/${id}`);
  return status === 200 && (body as { status?: unknown } | null)?.status === "running";
}

/** One read per request, shared by generateMetadata and the page. */
export const getReport = cache(async (identifier: string): Promise<ReportResult> => {
  if (!isReportIdentifier(identifier)) return { kind: "missing", rescan: false, running: false };
  try {
    // Soft not-found: the API answers 200 with {_st: "not_found"} instead of a 404.
    const { status, body } = await getJson(`/api/scan/results/${identifier}`, { "X-Prefer-Soft-NotFound": "1" });
    const record = body as { _st?: unknown; rescan_needed?: unknown } | null;
    if (status === 404 || record?._st === "not_found") {
      return { kind: "missing", rescan: record?.rescan_needed === true, running: await isRunning(identifier) };
    }
    if (status !== 200) return { kind: "error" };
    const report = buildReportView(body, identifier);
    if (report?.kind === "report" && isExtensionId(identifier)) noteReport(report.facts.scannedAt);
    return report ? { kind: "report", report } : { kind: "missing", rescan: false, running: false };
  } catch (error) {
    console.error("Scan API read failed", error instanceof Error ? error.message : error);
    return { kind: "error" };
  }
});

export interface RecentScan {
  id: string;
  name: string;
  scannedAt: string | null;
  users: number | null;
  rating: number | null;
  verdict: Verdict;
  verdictLabel: string;
  /** Each check's level and coverage, in the order security, privacy, governance; null when not all three are recorded. */
  checks: { dimension: Dimension; level: Level; coverage: Coverage }[] | null;
}

const DIMENSION_ORDER: Dimension[] = ["security", "privacy", "governance"];

function readChecks(value: unknown): RecentScan["checks"] {
  if (!Array.isArray(value)) return null;
  const checks = DIMENSION_ORDER.map((dimension) => {
    const found = value.filter((a) => a && typeof a === "object" && (a as Record<string, unknown>).dimension === dimension) as Record<string, unknown>[];
    const a = found.length === 1 ? found[0] : null;
    return a && typeof a.level === "string" && a.level in LEVEL_LABEL && typeof a.coverage === "string" && a.coverage in COVERAGE_LABEL
      ? { dimension, level: a.level as Level, coverage: a.coverage as Coverage }
      : null;
  });
  return checks.every(Boolean) ? (checks as NonNullable<RecentScan["checks"]>) : null;
}

const num = (v: unknown) => (typeof v === "number" && Number.isFinite(v) ? v : null);

/**
 * A scan record from /api/recent or /api/history as a list row, or null if it
 * has no verdict to show. Public lists take store extensions only; a user's
 * history also has private uploads, whose ids are any report identifier.
 */
function scanRow(row: unknown, validId: (id: string) => boolean = isExtensionId): RecentScan | null {
  if (!row || typeof row !== "object") return null;
  const r = row as Record<string, unknown>;
  const meta = (r.metadata && typeof r.metadata === "object" ? r.metadata : {}) as Record<string, unknown>;
  const id = typeof r.extension_id === "string" && validId(r.extension_id) ? r.extension_id : null;
  const name = [r.extension_name, meta.title].find((v): v is string => typeof v === "string" && v.trim() !== "")?.trim();
  const lead = buildReportLead(r);
  if (!id || !name || !lead.verdict) return null;
  return {
    id,
    name,
    scannedAt: typeof r.timestamp === "string" ? r.timestamp : null,
    users: num(meta.user_count),
    rating: num(meta.rating),
    verdict: lead.verdict,
    verdictLabel: lead.verdictLabel,
    checks: readChecks(r.assessments),
  };
}

/**
 * The latest public reports, for the list on /scan. Each row's verdict is read
 * the way its report reads it (buildReportLead), so the two always agree. The
 * per-check levels come from the record's assessments, which match the
 * report's decision table.
 *
 * The API answers with whole scan records (about 200 KB each), well over the
 * 2 MB that Next.js keeps in its fetch cache, so the fetch itself is never
 * cached. The parsed rows are small and are cached for five minutes instead,
 * one entry per limit. A failed read, or one with no reports, throws inside
 * the cache, so it is not kept, and is retried on the next visit.
 *
 * A scan that finishes opens its report, which changes the list's version
 * (recent-version.ts). The version is part of the cache key, so the next visit
 * reads a list that has the new scan. Only the short list does this: a long one
 * is a heavy read for the API, so it is read again only when its time is up.
 */
const readRecentScans = unstable_cache(
  // The version is only here to be part of the cache key.
  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  async (limit: number, version: string): Promise<RecentScan[]> => {
    const res = await fetch(`${origin()}/api/recent?limit=${limit}`, {
      headers: { accept: "application/json" },
      cache: "no-store",
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) throw new Error(`GET /api/recent answered ${res.status}`);
    const body = (await res.json()) as { recent?: unknown };
    const rows = Array.isArray(body.recent) ? body.recent : [];
    const parsed = rows.flatMap((row) => scanRow(row) ?? []);
    // An empty list is more likely a failed read than an empty database; throw
    // so it is not cached and the next visit asks again.
    if (parsed.length === 0) throw new Error("GET /api/recent returned no reports");
    return parsed;
  },
  ["recent-scans", "v2"],
  { revalidate: 300 },
);

/** The most reports a list can hold and still be read again for each new scan. */
export const SHORT_LIST = 12;

/** The last list read for each limit, shown when the read for a new version fails. */
const lastRead = new Map<number, RecentScan[]>();

export const getRecentScans = cache(async (limit = 10): Promise<RecentScan[]> => {
  try {
    const rows = await readRecentScans(limit, limit > SHORT_LIST ? "0" : listVersion());
    lastRead.set(limit, rows);
    return rows;
  } catch (error) {
    console.error("Recent scans read failed", error instanceof Error ? error.message : error);
    return lastRead.get(limit) ?? [];
  }
});

/** How many reports the last full read of a list held, if it has been read. */
export const recentCount = (limit: number): number | undefined => lastRead.get(limit)?.length;

/** Google's Picture-in-Picture Extension, the real example on the homepage. */
export const SHOWCASE_ID = "hkgfoiooedgoejojocmhlaklaeopbecg";

/** A real extension the homepage can show going through the checks. */
export interface Showcase {
  id: string;
  name: string;
  scannedAt: string | null;
  verdictLabel: string;
  /** Its store icon as a data: address, so the picture never waits for one. */
  icon: string | null;
}

async function readIcon(id: string): Promise<string | null> {
  try {
    const res = await fetch(`${origin()}/api/scan/icon/${id}`, { cache: "no-store", signal: AbortSignal.timeout(4_000) });
    const type = res.headers.get("content-type")?.split(";")[0] ?? "";
    const bytes = res.ok && /^image\/(png|jpeg|webp)$/.test(type) ? Buffer.from(await res.arrayBuffer()) : null;
    return bytes && bytes.length > 0 && bytes.length <= 20_000 ? `data:${type};base64,${bytes.toString("base64")}` : null;
  } catch {
    return null;
  }
}

const readShowcase = unstable_cache(
  async (id: string): Promise<Showcase | null> => {
    const [{ status, body }, icon] = await Promise.all([
      getJson(`/api/scan/results/${id}`, { "X-Prefer-Soft-NotFound": "1" }, 4_000),
      readIcon(id),
    ]);
    // A failed read throws, so it is not kept.
    if (status !== 200) throw new Error(`the report answered ${status}`);
    const row = scanRow(body);
    return row?.verdict === "ALLOW" ? { id: row.id, name: row.name, scannedAt: row.scannedAt, verdictLabel: row.verdictLabel, icon } : null;
  },
  ["showcase", "v3"],
  { revalidate: 1800 },
);

/** The read under way, which every visit waiting for it shares; the last answer; and when to ask again after a failure. */
const showcase: { reading: Promise<Showcase | null> | null; last: Showcase | null; retryAt: number } = { reading: null, last: null, retryAt: 0 };

/**
 * The saved report of one real extension, only while its verdict is Allowed:
 * the homepage never names an extension with any other. Null otherwise. When
 * the API can't be read, the last answer stays and the API is left alone for a
 * minute, so a slow one doesn't slow every visit.
 */
export const getShowcase = cache(async (id: string): Promise<Showcase | null> => {
  const last = showcase.last?.id === id ? showcase.last : null;
  if (Date.now() < showcase.retryAt) return last;
  try {
    showcase.reading ??= readShowcase(id).finally(() => { showcase.reading = null; });
    return (showcase.last = await showcase.reading);
  } catch (error) {
    showcase.retryAt = Date.now() + 60_000;
    console.error("Showcase read failed", error instanceof Error ? error.message : error);
    return last;
  }
});

/** A scan-history row: a report with its verdict, or one whose report is being re-run or cannot be shown. */
export type HistoryRow =
  | ({ status: "report" } & RecentScan)
  | { status: "rescan" | "unavailable"; id: string; name: string; scannedAt: string | null };

export type HistoryResult = { kind: "ok"; rows: HistoryRow[] } | { kind: "signed-out" } | { kind: "off" } | { kind: "error" };

const HISTORY_LIMIT = 100;

function historyRow(row: unknown): HistoryRow | null {
  if (!row || typeof row !== "object") return null;
  const r = row as Record<string, unknown>;
  const pending = r.needs_rescan === true ? "rescan" : r.unavailable === true ? "unavailable" : null;
  if (!pending) {
    const scan = scanRow(row, isReportIdentifier);
    return scan ? { status: "report", ...scan } : null;
  }
  const id = typeof r.extension_id === "string" && isReportIdentifier(r.extension_id) ? r.extension_id : null;
  if (!id) return null;
  const name = typeof r.extension_name === "string" && r.extension_name.trim() ? r.extension_name.trim() : id;
  const when = [r.timestamp, r.scanned_at, r.created_at].find((v): v is string => typeof v === "string");
  return { status: pending, id, name, scannedAt: when ?? null };
}

/**
 * The signed-in user's scan history (GET /api/history, newest first), read
 * with their access token on every request; never cached.
 */
export async function getScanHistory(token: string): Promise<HistoryResult> {
  try {
    const { status, body } = await getJson(`/api/history?limit=${HISTORY_LIMIT}`, { authorization: `Bearer ${token}` });
    if (status === 401) return { kind: "signed-out" };
    if (status === 404 || status === 501 || status === 503) return { kind: "off" };
    if (status !== 200) return { kind: "error" };
    const rows = (body as { history?: unknown } | null)?.history;
    return { kind: "ok", rows: Array.isArray(rows) ? rows.flatMap((row) => historyRow(row) ?? []) : [] };
  } catch (error) {
    console.error("Scan history read failed", error instanceof Error ? error.message : error);
    return { kind: "error" };
  }
}
