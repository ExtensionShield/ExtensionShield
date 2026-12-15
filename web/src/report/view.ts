/**
 * Everything the report page shows, read from one scan detail response
 * (GET /api/scan/results/{id}). It is the current site's report
 * (ScanResultsPageV2.jsx) as data: the same sources, the same wording, and
 * no numeric score. Components only lay this out.
 */
import { buildReportLead, type ReportLead } from "./model/reportLead";
import { BASIS_LABEL, COVERAGE_LABEL, LEVEL_LABEL, readDecisionTable } from "./model/decisionTable";
import { extractFindingsByLayer, normalizeScanResultSafe } from "./model/normalizeScanResult";
import {
  findingCategory,
  findingSeverityLevel,
  preciseFindingTitle,
  resolveDecisionAuthorityDisplay,
  resolveEvidenceAvailability,
  resolveFindingEvidenceLabel,
  resolveIssueOverview,
  resolveScanAvailability,
  resolveStoreStatus,
  resolveVerdictDisplay,
  severityBadge,
  severityLabel,
  severityTone,
  type IssueOverview,
  type SeverityLevel,
  type Tone,
} from "./model/reportDisplay";
import { readScanLimitations } from "./model/scanDecision";
import { buildLayerModalModel, REPORT_DOMAIN, REPORT_DOMAINS, type LayerModalModel } from "./model/layerFactors";
import { buildEvidenceDetails, type EvidenceDetails } from "./model/evidenceDetails";
import type { EvidenceItemVM, KeyFindingVM, RawScanResult } from "./model/reportTypes";

type Rec = Record<string, unknown>;
type Layer = "security" | "privacy" | "governance";
const LAYERS: Layer[] = ["security", "privacy", "governance"];
const DIMENSION_LABEL: Record<Layer, string> = { security: "Security", privacy: "Privacy", governance: "Governance" };

const isRec = (v: unknown): v is Rec => v !== null && typeof v === "object" && !Array.isArray(v);
const str = (v: unknown): string | null => (typeof v === "string" && v.trim() ? v.trim() : null);
const EXTENSION_ID = /^[a-p]{32}$/;

/** Chrome i18n placeholders and JSON chaff are never shown as a description. */
const isPlaceholder = (t: string) => /^__MSG_[A-Za-z0-9@_]+__$/.test(t);
const CHAFF = new Set(["[]", "{}", "null", "undefined", "false", "true"]);

function description(raw: Rec): string | null {
  const summary = isRec(raw.summary) ? raw.summary : {};
  const rvmMeta = isRec(raw.report_view_model) && isRec(raw.report_view_model.meta) ? raw.report_view_model.meta : {};
  const candidates = [
    isRec(raw.metadata) ? raw.metadata.description : null,
    isRec(raw.manifest) ? raw.manifest.description : null,
    rvmMeta.description,
    summary.summary,
    summary.one_liner,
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

export interface FindingDetail {
  key: string;
  value: string;
  snippet?: boolean;
}

export interface KeyFindingView {
  id: string;
  title: string;
  level: SeverityLevel;
  tone: Tone;
  badge: string;
  severity: string;
  category: string;
  evidenceLabel: string;
  /** The finding's own sentence from the scan, shown when the row is opened. */
  summary: string | null;
  details: FindingDetail[];
  /** Evidence items the "View evidence" panel opens. */
  evidence: (EvidenceItemVM & { id: string })[];
}

export interface LayerView {
  layer: Layer;
  title: string;
  levelLabel: string;
  tone: string;
  coverageLabel: string | null;
  topFindings: string[];
  deciding: boolean;
  modal: LayerModalModel;
}

export interface DecisionEvidenceView {
  authoritative: boolean;
  assessments: string[];
  findings: string[];
  notes: number;
  policyVersion: string | null;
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
        decisionBasis: string | null;
        decisionNotes: string[];
        evidence: DecisionEvidenceView | null;
      };
      banners: {
        /** The scan failed but a decision was saved from what was available. */
        partial: { message: string; canRescan: boolean } | null;
        /** Code coverage was recorded by an older inventory. */
        outdatedCoverage: boolean;
      };
      layers: LayerView[];
      reputationNote: string;
      keyFindings: KeyFindingView[];
      issueOverview: IssueOverview;
      evidenceDetails: EvidenceDetails;
      similar: { id: string | null; name: string; users: number | null; rating: number | null; icon: string | null }[];
    };

function lineRange(start: unknown, end: unknown): string {
  if (typeof start !== "number" || start <= 0) return "";
  return `:${start}${typeof end === "number" && end > start ? `–${end}` : ""}`;
}

function findingDetails(f: KeyFindingVM): FindingDetail[] {
  const ev = f.evidence;
  if (!ev || !ev.available) return [];
  const rows: FindingDetail[] = [];
  if (ev.filePath) rows.push({ key: "File", value: `${ev.filePath}${lineRange(ev.lineStart, ev.lineEnd)}` });
  if (ev.snippet) rows.push({ key: "Snippet", value: ev.snippet, snippet: true });
  if (ev.permission) rows.push({ key: "Permission", value: ev.permission });
  if (ev.hostPermission) rows.push({ key: "Host access", value: ev.hostPermission });
  if (ev.kind === "manifest" && ev.manifestField && !ev.permission) rows.push({ key: "Manifest", value: ev.manifestField });
  if (ev.rulepack || ev.ruleId) {
    rows.push({ key: "Rule", value: ev.rulepack ? `${ev.rulepack}${ev.ruleId ? `::${ev.ruleId}` : ""}` : String(ev.ruleId) });
  }
  if (ev.finalReason) rows.push({ key: "Reason", value: ev.finalReason });
  if (ev.actionRequired && ev.actionRequired !== ev.finalReason) rows.push({ key: "Action", value: ev.actionRequired });
  const analyzer = (ev as { analyzer?: string; reason?: string }).analyzer;
  const reason = (ev as { analyzer?: string; reason?: string }).reason;
  if (analyzer) rows.push({ key: "Coverage", value: `${analyzer}${reason ? ` — ${reason}` : ""}` });
  return rows;
}

const dedupe = (findings: KeyFindingVM[]) => {
  const seen = new Set<string>();
  return findings.filter((f) => {
    const key = f.title?.toLowerCase() || "";
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
};

function partialBanner(raw: Rec): { message: string; canRescan: boolean } | null {
  if (raw.status !== "failed" || !(raw.final_verdict || raw.report_view_model)) return null;
  const err = str(raw.error) ?? "Some analysis steps failed";
  const downloadFailed = err.includes("download") && (err.includes("failed") || err.includes("sources failed") || err.includes("returned no file"));
  return {
    message: downloadFailed
      ? "Partial report: We couldn't download the extension package. The limited findings below are based on available data (e.g. store listing)."
      : `Partial report: ${err}. The limited findings below are based on available data (e.g. manifest, webstore).`,
    canRescan: !raw.rescan_needed,
  };
}

function decisionEvidence(raw: unknown): DecisionEvidenceView | null {
  const table = readDecisionTable(raw);
  // The record is shown once it decides the verdict; a preview is never public.
  if (!table || !table.authoritative) return null;
  const shown = table.findings.filter((f) => f.level === "violation" || f.level === "concern");
  return {
    authoritative: true,
    assessments: table.assessments.map(
      (a) => `${DIMENSION_LABEL[a.dimension]}: ${LEVEL_LABEL[a.level]}. ${COVERAGE_LABEL[a.coverage]}.`
    ),
    findings: shown.map(
      (f) =>
        `${LEVEL_LABEL[f.level]}: ${f.label}${f.basis && BASIS_LABEL[f.basis] ? ` (${BASIS_LABEL[f.basis]})` : ""}${f.examples.length ? ` ${f.examples.join(", ")}` : ""}`
    ),
    notes: table.findings.length - shown.length,
    policyVersion: table.policyVersion,
  };
}

/** Layer reasons, picked from the decision's reasons by keyword as the current site does. */
const LAYER_REASON = {
  security: /security|sast|malware/,
  privacy: /privacy|exfil|tracking/,
  governance: /governance|policy|tos|disclosure/,
} satisfies Record<Layer, RegExp>;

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
  const display = resolveVerdictDisplay(lead.verdict);
  const scores = vm.scores;
  const limitations = readScanLimitations(raw);
  const authority = resolveDecisionAuthorityDisplay(scores?.decisionAuthority);
  const manifest = isRec(raw.manifest) ? raw.manifest : {};
  const metadata = isRec(raw.metadata) ? raw.metadata : {};
  const scannedVersion = str(manifest.version);
  const listedVersion = str(metadata.version);
  const storeUrl = httpUrl(vm.meta.storeUrl) ?? `https://chromewebstore.google.com/detail/_/${extensionId}`;

  const byLayer = extractFindingsByLayer(raw as RawScanResult);
  const layerFindings = (layer: Layer) =>
    dedupe([...(vm.keyFindings?.filter((f) => f.layer === layer) || []), ...byLayer[layer]]);
  const evidenceIndex = vm.evidenceIndex || {};
  const resolveEvidence = (ids: string[] | undefined) =>
    (Array.isArray(ids) ? ids : []).filter((id) => id && evidenceIndex[id]);

  const order: Record<SeverityLevel, number> = { high: 3, medium: 2, low: 1, info: 0 };
  const allFindings = LAYERS.flatMap(layerFindings)
    .filter((f) => f && f.title)
    .map((f) => {
      const ids = resolveEvidence(f.evidenceIds);
      return { f, ids, level: findingSeverityLevel(f) };
    })
    .sort((a, b) => order[b.level] - order[a.level]);

  const keyFindings: KeyFindingView[] = allFindings.slice(0, 5).map(({ f, ids, level }, i) => ({
    id: `finding-${i + 1}`,
    title: preciseFindingTitle(f.title),
    level,
    tone: severityTone(level),
    badge: severityBadge(level),
    severity: severityLabel(level),
    category: findingCategory(f),
    evidenceLabel: resolveFindingEvidenceLabel(f, ids.length),
    summary: str(f.summary),
    details: findingDetails(f),
    evidence: ids.flatMap((id) => {
      const item = evidenceIndex[id];
      return item ? [{ id, ...item }] : [];
    }),
  }));

  const evidenceAvailability = resolveEvidenceAvailability(raw);
  const reasons = scores?.reasons ?? [];
  const layers: LayerView[] = lead.tiles.map((t) => {
    const layer = t.dimension as Layer;
    return {
      layer,
      title: t.title,
      levelLabel: t.levelLabel,
      tone: t.tone,
      coverageLabel: t.coverageLabel,
      topFindings: t.topFindings,
      deciding: t.deciding,
      modal: buildLayerModalModel({
        factors: vm.factorsByLayer?.[layer] || [],
        keyFindings: layerFindings(layer),
        layerReasons: reasons.filter((r) => LAYER_REASON[layer].test(r.toLowerCase())),
        evidence: { ...evidenceAvailability },
      }),
    };
  });

  const pd = vm.publisherDisclosures;
  const similarRaw = Array.isArray(raw.similar_extensions)
    ? raw.similar_extensions
    : Array.isArray(metadata.similar_extensions)
      ? metadata.similar_extensions
      : [];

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
      decisionBasis: authority?.fallbackLabel ?? null,
      decisionNotes: [
        ...new Set([
          ...reasons,
          ...limitations.reasons,
          ...(limitations.incomplete ? ["Stored decision evidence is incomplete."] : []),
        ]),
      ],
      evidence: decisionEvidence(raw),
    },
    banners: {
      partial: partialBanner(raw),
      outdatedCoverage:
        raw.visibility !== "private" &&
        raw.status === "completed" &&
        !raw.rescan_needed &&
        isRec(raw.code_coverage) &&
        raw.code_coverage.status === "outdated",
    },
    layers,
    reputationNote: REPORT_DOMAINS.find((d) => d.id === REPORT_DOMAIN.REPUTATION_MAINTENANCE)?.note || "",
    keyFindings,
    issueOverview: resolveIssueOverview(allFindings.map(({ f }) => f)),
    evidenceDetails: buildEvidenceDetails(raw, vm),
    similar: similarRaw.filter(isRec).flatMap((s) => {
      const n = str(s.name);
      return n
        ? [{
            id: str(s.extensionId),
            name: n,
            users: typeof s.users === "number" ? s.users : null,
            rating: typeof s.rating === "number" ? s.rating : null,
            icon: httpUrl(s.iconUrl),
          }]
        : [];
    }),
  };
}
