/**
 * "Evidence & Technical Details": the scan inputs and analyzer outputs behind a
 * report, in six groups. Ported row for row from the current site's
 * EvidenceTechnicalDetails.jsx so both show the same rows, counts and wording.
 */
import { readScanDecision, readScanLimitations } from "./scanDecision";
import { toRelativeEvidencePath } from "./normalizeScanResult";
import { resolveAnalyzerCoverage } from "./reportDisplay";
import type { ReportViewModel } from "./reportTypes";

type Rec = Record<string, unknown>;
export type Tone = "good" | "warn" | "bad" | "info" | "neutral";

export const EVIDENCE_TABS = [
  { key: "permissions", label: "Permissions" },
  { key: "manifest", label: "Manifest" },
  { key: "code", label: "Code/SAST" },
  { key: "network", label: "Network" },
  { key: "governance", label: "Governance" },
  { key: "coverage", label: "Coverage" },
] as const;
export type EvidenceTab = (typeof EVIDENCE_TABS)[number]["key"];

const LOCAL_PATH_RE = /(?:\/Users\/|\/home\/|\b[A-Za-z]:\/(?!\/)|extensions_storage\/|extracted_[^/\s]+\/)\S+/g;
const HIGH_RISK_PERMISSIONS = new Set(["cookies", "debugger", "downloads", "history", "management", "nativeMessaging", "proxy", "webRequest", "webRequestBlocking"]);
const MEDIUM_RISK_PERMISSIONS = new Set(["tabs", "webNavigation", "activeTab", "scripting", "clipboardRead", "clipboardWrite", "identity", "tabCapture", "desktopCapture"]);

const isRec = (v: unknown): v is Rec => v !== null && typeof v === "object" && !Array.isArray(v);
const rec = (v: unknown): Rec => (isRec(v) ? v : {});

function asArray(value: unknown): unknown[] {
  if (!value) return [];
  return Array.isArray(value) ? value : [value];
}

function cleanText(value: unknown): string {
  if (value === null || value === undefined) return "";
  return String(value).replace(LOCAL_PATH_RE, (match) => toRelativeEvidencePath(match));
}

function cleanPath(value: unknown): string {
  return cleanText(toRelativeEvidencePath(value));
}

function compactList(items: unknown, limit = 3): string {
  const clean = asArray(items).map(cleanText).filter(Boolean);
  if (!clean.length) return "Not declared";
  const head = clean.slice(0, limit).join(", ");
  const extra = clean.length > limit ? ` +${clean.length - limit} more` : "";
  return `${head}${extra}`;
}

export function severityTone(value: unknown): Tone {
  const s = String(value || "").toLowerCase();
  if (["critical", "error", "high", "block", "blocked", "fail", "failed", "malicious"].includes(s)) return "bad";
  if (["medium", "warning", "warn", "review", "needs_review", "partial", "caution", "suspicious"].includes(s)) return "warn";
  if (["low", "info", "clean", "pass", "passed", "allow", "full", "scanned", "ok"].includes(s)) return "good";
  return "neutral";
}

const PERMISSION_EXPLANATION: Record<string, string> = {
  tabs: "Read browser tab metadata and interact with tab state.",
  storage: "Store and retrieve extension data locally.",
  cookies: "Read or modify browser cookies where allowed.",
  webnavigation: "Observe browser navigation events.",
  webrequest: "Observe or intercept network requests.",
  webrequestblocking: "Block or modify network requests.",
  scripting: "Inject scripts into allowed pages.",
  activetab: "Access the active tab after user interaction.",
  tabcapture: "Capture audio or video from a browser tab when the extension invokes the capture flow.",
  desktopcapture: "Request capture of a screen, window, or tab through Chrome’s desktop capture flow.",
  debugger: "Attach to a browser target through the DevTools protocol. Powerful capability; review whether it matches the extension purpose.",
  history: "Read browsing history.",
  downloads: "Manage browser downloads.",
};

const isBroadHost = (name: string) => name.includes("<all_urls>") || name.includes("*://*/*");

function permissionExplanation(name: string, type: "API" | "Host"): string {
  if (type === "Host") {
    return isBroadHost(name)
      ? "Allows access to all matching web pages. This broad capability increases review scope, but is not proof of misuse."
      : "Allows access to pages matching this host pattern.";
  }
  return PERMISSION_EXPLANATION[name.toLowerCase()] || "Requested browser capability declared by the extension.";
}

type Sensitivity = "High" | "Medium" | "Low";

function permissionRisk(name: string, type: "API" | "Host", vm: Partial<ReportViewModel["permissions"]>): Sensitivity {
  const highRisk = new Set([...(vm.highRiskPermissions || []), ...(vm.unreasonablePermissions || []), ...(vm.broadHostPatterns || [])]);
  if (highRisk.has(name)) return "High";
  if (type === "Host") return isBroadHost(name) ? "High" : "Medium";
  if (HIGH_RISK_PERMISSIONS.has(name)) return "High";
  if (MEDIUM_RISK_PERMISSIONS.has(name)) return "Medium";
  return "Low";
}

export interface PermissionRow { id: string; name: string; type: "API" | "Host"; risk: Sensitivity; why: string; source: string }
export interface ManifestRow { id: string; label: string; value: string; status: string }
export interface CodeRow { id: string; rule: string; severity: string; file: string; line: number | null; endLine: number | null; snippet: string }
export interface NetworkRow { id: string; target: string; kind: string; status: string; evidence: string }
export interface GovernanceRow { id: string; rulepack: string; ruleId: string; verdict: string; reason: string; matched: boolean; action: string }
export type CoverageRow = ReturnType<typeof resolveAnalyzerCoverage>[number];

function buildPermissionsRows(vm: Partial<ReportViewModel> | null): PermissionRow[] {
  const permissions: Partial<ReportViewModel["permissions"]> = vm?.permissions || {};
  const row = (type: "API" | "Host") => (name: string): PermissionRow => ({
    id: `${type === "API" ? "api" : "host"}:${name}`,
    name: cleanText(name),
    type,
    risk: permissionRisk(name, type, permissions),
    why: permissionExplanation(name, type),
    source: "manifest.json",
  });
  return [...(permissions.apiPermissions || []).map(row("API")), ...(permissions.hostPermissions || []).map(row("Host"))];
}

function getManifest(raw: Rec): Rec {
  const bundle = rec(raw.governance_bundle);
  return rec(raw.manifest || rec(bundle.facts).manifest || rec(bundle.signal_pack).manifest);
}

function buildManifestRows(raw: Rec): ManifestRow[] {
  const manifest = getManifest(raw);
  if (!Object.keys(manifest).length) return [];
  const csp = manifest.content_security_policy;
  const war = manifest.web_accessible_resources;
  const warItems = Array.isArray(war)
    ? war.flatMap((r) => (isRec(r) ? (r.resources || r.matches || r) : r))
    : war;
  return [
    { id: "manifest-version", label: "Manifest version", value: manifest.manifest_version ? `Manifest V${manifest.manifest_version}` : "Not declared", status: manifest.manifest_version ? "Present" : "Missing" },
    { id: "csp", label: "Content Security Policy", value: csp ? cleanText(typeof csp === "string" ? csp : JSON.stringify(csp)) : "Not declared", status: csp ? "Present" : "Missing" },
    { id: "host-permissions", label: "Host permissions", value: compactList(manifest.host_permissions), status: `${asArray(manifest.host_permissions).length}` },
    { id: "optional-permissions", label: "Optional permissions", value: compactList(manifest.optional_permissions), status: `${asArray(manifest.optional_permissions).length}` },
    {
      id: "content-scripts",
      label: "Content scripts",
      value: asArray(manifest.content_scripts).length
        ? asArray(manifest.content_scripts).map((script) => `${compactList(rec(script).matches, 2)} -> ${compactList(rec(script).js, 2)}`).join("; ")
        : "Not declared",
      status: `${asArray(manifest.content_scripts).length}`,
    },
    { id: "web-accessible", label: "Web accessible resources", value: compactList(warItems || war), status: `${asArray(war).length}` },
    { id: "externally-connectable", label: "Externally connectable", value: manifest.externally_connectable ? cleanText(JSON.stringify(manifest.externally_connectable)) : "Not declared", status: manifest.externally_connectable ? "Present" : "None" },
  ];
}

const positive = (v: unknown): number | null => (typeof v === "number" && v ? v : null);

function extractSastRows(raw: Rec, vm: Partial<ReportViewModel> | null): CodeRow[] {
  const rows: CodeRow[] = [];
  const sast = rec(raw.sast_results || rec(rec(raw.governance_bundle).signal_pack).sast);
  const findings = sast.sast_findings || sast.sastFindings || {};
  if (isRec(findings)) {
    Object.entries(findings).forEach(([filePath, fileFindings]) => {
      asArray(fileFindings).forEach((item, index) => {
        const finding = rec(item);
        const extra = rec(finding.extra);
        const path = cleanPath(finding.path || filePath);
        rows.push({
          id: `sast:${filePath}:${index}`,
          rule: cleanText(finding.check_id || extra.message || "SAST finding"),
          severity: cleanText(extra.severity || finding.severity || "Info"),
          file: path || "File not provided",
          line: positive(rec(finding.start).line) ?? positive(finding.line_number),
          endLine: positive(rec(finding.end).line),
          snippet: cleanText(extra.lines || finding.code_snippet || ""),
        });
      });
    });
  }

  Object.entries(vm?.evidenceIndex || {}).forEach(([id, evidence]) => {
    if (!evidence?.filePath || !String(evidence.toolName || "").toLowerCase().includes("sast")) return;
    if (rows.some((row) => row.file === cleanPath(evidence.filePath) && row.line === evidence.lineStart)) return;
    rows.push({
      id: `evidence:${id}`,
      rule: cleanText(evidence.toolName || "SAST evidence"),
      severity: "Info",
      file: cleanPath(evidence.filePath),
      line: positive(evidence.lineStart),
      endLine: positive(evidence.lineEnd),
      snippet: cleanText(evidence.snippet || ""),
    });
  });

  return rows;
}

function extractNetworkRows(raw: Rec, vm: Partial<ReportViewModel> | null): NetworkRow[] {
  const rows: NetworkRow[] = [];
  const na = rec(raw.network_analysis);
  const nr = rec(raw.network_results);
  const ne = rec(raw.network_evidence);
  const candidates = [na.domains, na.urls, na.endpoints, na.requests, nr.domains, nr.urls, nr.endpoints, ne.domains, ne.urls].flatMap(asArray);

  candidates.forEach((entry, index) => {
    const e = rec(entry);
    const target = typeof entry === "string" ? entry : (e.domain || e.url || e.endpoint || e.host);
    if (!target) return;
    rows.push({
      id: `network:${index}`,
      target: cleanText(target),
      kind: cleanText(typeof entry === "string" ? "Observed endpoint" : (e.type || e.kind || "Observed endpoint")),
      status: "Observed",
      evidence: cleanText(typeof entry === "string" ? "" : (e.reason || e.source || e.sink || e.file || "")),
    });
  });

  if (!rows.length) {
    (vm?.permissions?.hostPermissions || []).slice(0, 8).forEach((host, index) => {
      rows.push({
        id: `network-capability:${index}`,
        target: cleanText(host),
        kind: "Capability",
        status: "Declared access",
        evidence: "Host permission capability; not proof of network exfiltration.",
      });
    });
  }

  return rows;
}

function extractGovernanceRows(raw: Rec): GovernanceRow[] {
  if (readScanLimitations(raw).scoped) return [];
  const bundle = rec(raw.governance_bundle);
  const ruleResults = [
    ...asArray(rec(bundle.rule_results).rule_results),
    ...asArray(rec(bundle.report).rule_results),
    ...asArray(rec(raw.rule_results).rule_results),
    ...asArray(raw.rule_results),
  ];
  const rows: GovernanceRow[] = ruleResults
    .filter(isRec)
    .map((rule, index) => ({
      id: `gov:${rule.rulepack || "rule"}:${rule.rule_id || index}`,
      rulepack: cleanText(rule.rulepack || "Governance"),
      ruleId: cleanText(rule.rule_id || rule.id || "Rule"),
      verdict: cleanText(rule.verdict || "Review"),
      reason: cleanText(rule.explanation || rule.reason || ""),
      matched: String(rule.verdict || "").toUpperCase() !== "ALLOW",
      action: cleanText(rule.recommended_action || rule.action_required || ""),
    }));

  // Rules that matched first; the rest are listed as evaluated.
  rows.sort((a, b) => Number(b.matched) - Number(a.matched));

  const decision = readScanDecision(raw);
  if (!rows.length && decision) {
    rows.push({
      id: "gov:decision",
      rulepack: cleanText(decision.authority || "Decision"),
      ruleId: "Final verdict",
      verdict: decision.verdict,
      reason: cleanText(decision.reasons.join(" · ")),
      action: "",
      matched: true,
    });
  }
  return rows;
}

export interface EvidenceDetails {
  permissions: PermissionRow[];
  manifest: ManifestRow[];
  code: CodeRow[];
  /** The SAST coverage row, which words the Code/SAST empty state. */
  codeStatus: CoverageRow | null;
  network: NetworkRow[];
  governance: GovernanceRow[];
  coverage: CoverageRow[];
  counts: Record<EvidenceTab, number>;
}

export function buildEvidenceDetails(raw: unknown, vm: ReportViewModel | null): EvidenceDetails {
  const r = rec(raw);
  const coverage = resolveAnalyzerCoverage(r);
  const data = {
    permissions: buildPermissionsRows(vm),
    manifest: buildManifestRows(r),
    code: extractSastRows(r, vm),
    codeStatus: coverage.find((row) => row.key === "sast") || null,
    network: extractNetworkRows(r, vm),
    governance: extractGovernanceRows(r),
    coverage,
  };
  return {
    ...data,
    counts: {
      permissions: data.permissions.length,
      manifest: data.manifest.filter((row) => row.value && row.value !== "Not declared").length,
      code: data.code.length,
      network: data.network.length,
      // Rules that matched, not every rule evaluated.
      governance: data.governance.filter((row) => row.matched).length,
      coverage: data.coverage.length,
    },
  };
}

/** The Code/SAST tab's empty-state sentence for the SAST coverage state. */
export function codeEmptyMessage(status: CoverageRow | null): string {
  switch (status?.state) {
    case "failed": return "Code/SAST did not complete. No SAST findings are available from this scan.";
    case "no_code_scanned": return "Code/SAST analyzed 0 files. The extension code was not statically analyzed; this is not a clean result.";
    case "not_run": return "Code/SAST did not run for this scan. No code evidence is available.";
    case "scanned":
    case "full": return "Code/SAST ran and reported no code findings in the scan payload.";
    default: return "No SAST findings or code evidence were included in the scan payload.";
  }
}
