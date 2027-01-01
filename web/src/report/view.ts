/**
 * Everything the report page shows, read from one scan detail response
 * (GET /api/scan/results/{id}): the served verdict, the decision record's
 * findings, what the scan could not check and the store listing's facts. No
 * number is turned into a level here. Components only lay this out.
 */
import { buildReportLead, type ReportLead } from "./model/reportLead";
import { readDecisionTable } from "./model/decisionTable";
import { normalizeScanResultSafe } from "./model/normalizeScanResult";
import { resolveScanAvailability, resolveStoreStatus, resolveVerdictDisplay } from "./model/reportDisplay";
import { buildEvidenceDetails, matchesAt, type EvidenceDetails } from "./model/evidenceDetails";
import type { RawScanResult } from "./model/reportTypes";
import { buildFindings, type FindingView } from "./findings";

type Rec = Record<string, unknown>;

const isRec = (v: unknown): v is Rec => v !== null && typeof v === "object" && !Array.isArray(v);
const str = (v: unknown): string | null => (typeof v === "string" && v.trim() ? v.trim() : null);
const EXTENSION_ID = /^[a-p]{32}$/;

/** Chrome i18n placeholders and JSON chaff are never shown as a description. */
const isPlaceholder = (t: string) => /^__MSG_[A-Za-z0-9@_]+__$/.test(t);
const CHAFF = new Set(["[]", "{}", "null", "undefined", "false", "true"]);

function description(raw: Rec): string | null {
  const rvmMeta = isRec(raw.report_view_model) && isRec(raw.report_view_model.meta) ? raw.report_view_model.meta : {};
  const candidates = [
    isRec(raw.metadata) ? raw.metadata.description : null,
    isRec(raw.manifest) ? raw.manifest.description : null,
    rvmMeta.description,
  ];
  for (const c of candidates) {
    const t = str(c);
    if (t && !isPlaceholder(t) && !CHAFF.has(t)) return shortOverview(t);
  }
  return null;
}

/** First 250 characters, cut at a word boundary. */
function shortOverview(text: string): string {
  const max = 250;
  if (text.length <= max) return text;
  const cut = text.slice(0, max);
  const lastSpace = cut.lastIndexOf(" ");
  return `${cut.slice(0, lastSpace > max * 0.6 ? lastSpace : max).trim()}…`;
}

export interface PublisherView {
  trader: { label: string; description: string };
  website: string | null;
  supportEmail: string | null;
  privacyPolicy: string | null;
}

const TRADER = {
  TRADER: {
    label: "Trader",
    description: "This developer is registered as a trader in the EU. Consumer rights apply to purchases from this developer.",
  },
  NON_TRADER: {
    label: "Non-trader",
    description: "This developer has not identified itself as a trader. Consumer rights may not apply to contracts with this developer.",
  },
  UNKNOWN: { label: "Unknown", description: "Trader status unknown. Unable to determine if consumer rights apply." },
};

const httpUrl = (v: unknown): string | null => {
  const s = str(v);
  if (!s) return null;
  try {
    const u = new URL(s);
    return u.protocol === "http:" || u.protocol === "https:" ? u.href : null;
  } catch {
    return null;
  }
};

/** Which package was checked, and by which version of the rules. */
export interface ScanRecord {
  /** SHA-256 of the scanned package. */
  fingerprint: string | null;
  rules: string | null;
  policy: string | null;
  listingReadAt: string | null;
  /** When the store last said that it still lists the extension. */
  listedAt: string | null;
}

export type ReportPageView =
  | {
      kind: "unavailable";
      name: string;
      extensionId: string;
      /** A prior scan exists but the store listing can no longer be verified. */
      historical: boolean;
    }
  | {
      kind: "report";
      name: string;
      extensionId: string;
      storeUrl: string;
      scanId: string;
      icon: string;
      facts: {
        users: number | null;
        rating: number | null;
        ratingCount: number | null;
        version: string | null;
        versionLabel: "Scanned version" | "Listed version";
        scannedAt: string | null;
        updated: string | null;
      };
      description: string | null;
      publisher: PublisherView | null;
      verdict: {
        lead: ReportLead;
        headline: string;
        /** Store listing and scanned build differ. */
        buildNote: string | null;
      };
      banners: {
        /** The scan failed but a decision was saved from what was available. */
        partial: { message: string } | null;
      };
      /** Why a new scan would say more: this one is from an older scanner, or failed part way. */
      outdated: "older" | "incomplete" | null;
      findings: FindingView[];
      evidence: EvidenceDetails;
      record: ScanRecord;
    };

function partialBanner(raw: Rec): { message: string } | null {
  if (raw.status !== "failed" || !(raw.final_verdict || raw.report_view_model)) return null;
  const err = str(raw.error) ?? "Some analysis steps failed";
  const downloadFailed = err.includes("download") && (err.includes("failed") || err.includes("sources failed") || err.includes("returned no file"));
  return {
    message: downloadFailed
      ? "Partial report: We couldn't download the extension package. The limited findings below are based on available data (e.g. store listing)."
      : `Partial report: ${err}. The limited findings below are based on available data (e.g. manifest, webstore).`,
  };
}

const SHA256 = /^(?:sha256:)?([0-9a-f]{64})$/;

function scanRecord(raw: Rec): ScanRecord {
  const bundle = isRec(raw.governance_bundle) ? raw.governance_bundle : {};
  const facts = isRec(bundle.facts) ? bundle.facts : {};
  const decision = isRec(bundle.decision) ? bundle.decision : {};
  const listing = isRec(bundle.store_listing) ? bundle.store_listing : {};
  const extraction = isRec(listing.extraction) ? listing.extraction : {};
  const store = isRec(raw.store_status) ? raw.store_status : {};
  return {
    fingerprint: str(facts.artifact_hash)?.match(SHA256)?.[1] ?? null,
    rules: str(decision.decision_version),
    policy: readDecisionTable(raw)?.policyVersion ?? null,
    listingReadAt: extraction.status === "ok" ? str(extraction.extracted_at) : null,
    listedAt: store.status === "available" ? str(store.checked_at) : null,
  };
}

export function buildReportView(body: unknown, requestedId: string): ReportPageView | null {
  if (!isRec(body)) return null;
  const raw = body as Rec;
  const vm = normalizeScanResultSafe(raw as RawScanResult);
  if (!vm) return null;
  // Only Chrome Web Store reports are public; uploads (UUID ids) and anything else are not shown.
  const extensionId = str(raw.extension_id) ?? "";
  if (!EXTENSION_ID.test(extensionId)) return null;
  const name = str(vm.meta.name) ?? "Extension Analysis";

  const availability = resolveScanAvailability(raw);
  const store = resolveStoreStatus(raw);
  if (availability.unavailable || store.unavailable) {
    return { kind: "unavailable", name, extensionId, historical: store.unavailable && !availability.unavailable };
  }

  const lead = buildReportLead(raw);
  const partial = partialBanner(raw);
  const display = resolveVerdictDisplay(lead.verdict);
  const manifest = isRec(raw.manifest) ? raw.manifest : {};
  const metadata = isRec(raw.metadata) ? raw.metadata : {};
  const scannedVersion = str(manifest.version);
  const listedVersion = str(metadata.version);
  const storeUrl = httpUrl(vm.meta.storeUrl) ?? `https://chromewebstore.google.com/detail/_/${extensionId}`;

  const findings = lead.state === "assessed" ? buildFindings(readDecisionTable(raw), matchesAt(raw)) : [];
  const pd = vm.publisherDisclosures;
  return {
    kind: "report",
    name,
    extensionId,
    storeUrl,
    scanId: requestedId,
    icon: `/api/scan/icon/${extensionId}`,
    facts: {
      users: vm.meta.users ?? pd?.user_count ?? null,
      rating: vm.meta.rating ?? null,
      ratingCount: vm.meta.ratingCount ?? pd?.rating_count ?? null,
      version: str(vm.meta.version),
      versionLabel: scannedVersion ? "Scanned version" : "Listed version",
      scannedAt: str(vm.meta.scanTimestamp),
      updated: str(pd?.last_updated_iso),
    },
    description: description(raw),
    publisher: pd
      ? {
          trader: TRADER[pd.trader_status] ?? TRADER.UNKNOWN,
          website: httpUrl(pd.developer_website_url),
          supportEmail: str(pd.support_email),
          privacyPolicy: httpUrl(pd.privacy_policy_url),
        }
      : null,
    verdict: {
      lead,
      headline: lead.reason || display.headline,
      buildNote:
        scannedVersion && listedVersion && scannedVersion !== listedVersion
          ? `Store listing is version ${listedVersion}. The verdict applies to version ${scannedVersion}.`
          : null,
    },
    banners: { partial },
    outdated: partial
      ? "incomplete"
      : lead.state === "assessments_unavailable" || (isRec(raw.code_coverage) && raw.code_coverage.status === "outdated")
        ? "older"
        : null,
    findings,
    evidence: buildEvidenceDetails(raw, findings, lead.coverageNote, lead.state === "assessed"),
    record: scanRecord(raw),
  };
}
