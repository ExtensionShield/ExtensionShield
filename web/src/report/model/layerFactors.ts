// Pure helpers for presenting a scoring layer's factors. Kept in a separate
// module (no React components) so they stay unit-testable and don't trip
// react-refresh/only-export-components in the LayerModal component file.

import { toRelativeEvidencePath } from './normalizeScanResult';
import type { FactorVM, KeyFindingVM } from './reportTypes';

type Rec = Record<string, unknown>;

/** A scoring factor as the modal consumes it (FactorVM is assignable). */
export interface LayerFactor {
  name: string;
  severity?: number | null;
  confidence?: number | null;
  details?: unknown;
}

/** Structured evidence on a key finding (KeyFindingEvidence is assignable). */
export interface LayerFindingEvidence {
  kind?: string;
  available?: boolean;
  label?: string;
  filePath?: string;
  lineStart?: number | null;
  line?: number | null;
  lineEnd?: number | null;
  snippet?: string;
  permission?: string;
  hostPermission?: string;
  manifestField?: string;
  rulepack?: string;
  ruleId?: string;
  finalReason?: string;
  reason?: string;
  explanation?: string;
  actionRequired?: string;
  analyzer?: string;
}

/** A key finding as the modal consumes it (KeyFindingVM is assignable). */
export interface LayerFinding {
  title?: string;
  displayTitle?: string;
  severity?: number | string | null;
  category?: string;
  layer?: string;
  summary?: string;
  evidence?: LayerFindingEvidence;
}

/** A governance gate result. */
export interface LayerGateResult {
  gate_id?: string;
  triggered?: boolean;
  decision?: string;
  reasons?: unknown;
}

/**
 * Shared evidence-availability map (resolveEvidenceAvailability). A source set
 * to `false` was unavailable.
 */
export type EvidenceAvailability = Partial<Record<string, boolean>>;

export type FactorStatusType = 'issues' | 'unknown' | 'clear';
export type FactorTone = 'bad' | 'warn' | 'neutral' | 'good';

export interface EvidenceRow {
  key: string;
  value: string;
  kind: 'text' | 'snippet';
}

// Compile-time checks that the normalized view models fit the modal inputs.
const _factorVMFits = (f: FactorVM): LayerFactor => f;
const _findingVMFits = (f: KeyFindingVM): LayerFinding => f;
void _factorVMFits;
void _findingVMFits;

// Local-filesystem fragments that must never reach the UI (matches the audited
// LEAK_FRAGMENTS guard). Used to scrub free-text captions before display.
const LOCAL_PATH_RE = /\/Users\/|\/home\/|extensions_storage|extracted_|[A-Za-z]:[\\/]/;

/** Same as the JS `(factor && typeof factor.details === 'object' && factor.details) || {}`. */
function detailsOf(factor: unknown): Rec {
  if (!factor) return {};
  const details = (factor as { details?: unknown }).details;
  return (typeof details === 'object' && details) ? (details as Rec) : {};
}

/** Same as the JS `factor?.name`. */
function nameOf(factor: unknown): unknown {
  return factor == null ? undefined : (factor as { name?: unknown }).name;
}

/**
 * Scrub a free-text caption so it can never render a local absolute path.
 * Path-like tokens are rewritten to their extension-relative form; if anything
 * still looks local afterward, the caption is dropped entirely (returns '').
 */
function scrubLocalPaths(text: unknown): string {
  const s = String(text || '').trim();
  if (!s) return '';
  if (!LOCAL_PATH_RE.test(s)) return s;
  const cleaned = s.replace(/\S+/g, (tok) => (LOCAL_PATH_RE.test(tok) ? toRelativeEvidencePath(tok) : tok));
  return LOCAL_PATH_RE.test(cleaned) ? '' : cleaned;
}

function asStringArray(value: unknown): string[] {
  if (!value) return [];
  if (Array.isArray(value)) return value.flatMap(asStringArray).filter(Boolean);
  if (typeof value === 'string') {
    return value.split(',').map((v) => v.trim()).filter(Boolean);
  }
  return [];
}

function humanizeSignalToken(token: unknown): string {
  return String(token || '')
    .trim()
    .replace(/^prohibited_perm:/, '')
    .replace(/broad_host_access/g, 'broad host access')
    .replace(/travel_docs_tos_automation_risk/g, 'travel-docs automation policy risk')
    .replace(/travel_docs_third_party_processor_risk/g, 'travel-docs third-party processor policy risk')
    .replace(/\+/g, ' + ')
    .replace(/_/g, ' ')
    .replace(/\s+/g, ' ');
}

function summarizeTokens(values: string[], limit = 5): string {
  const unique = Array.from(new Set(values.map(humanizeSignalToken).filter(Boolean)));
  if (!unique.length) return '';
  const shown = unique.slice(0, limit).join(', ');
  return unique.length > limit ? `${shown} +${unique.length - limit} more` : shown;
}

/**
 * Build a short, truthful evidence caption for a single factor from real
 * analyzer output only — never invents text. Preference order:
 *   1. an explicit human `description` from the analyzer,
 *   2. publisher update age (`days_since_update`),
 *   3. a file[:line] reference (path always made extension-relative),
 *   4. a `reason` string.
 * Returns '' when the factor carries no presentable evidence. Any path is run
 * through the leak guard so `/Users`, `/home`, `extensions_storage`, and
 * `extracted_` fragments can never render.
 */
export function factorEvidenceCaption(factor: unknown): string {
  const details = detailsOf(factor);
  const name = nameOf(factor);

  if (typeof details.description === 'string' && details.description.trim()) {
    return scrubLocalPaths(details.description);
  }

  if (name === 'PermissionsBaseline') {
    const permissions = [
      ...asStringArray(details.high_risk_permissions),
      ...asStringArray(details.unreasonable_permissions),
      ...asStringArray(details.permission),
      ...asStringArray(details.permission_name),
    ];
    const text = summarizeTokens(permissions);
    if (text) return `Sensitive permissions: ${text}`;
  }

  if (name === 'PermissionCombos') {
    const combos = [
      ...asStringArray(details.triggered_combos),
      ...asStringArray(details.combo),
      ...asStringArray(details.combination),
    ];
    const text = summarizeTokens(combos);
    if (text) return `Combination: ${text}`;
  }

  if (name === 'ToSViolations') {
    const text = summarizeTokens(asStringArray(details.violations));
    if (text) return `Potential policy flags: ${text}`;
  }

  const days = details.days_since_update;
  if (typeof days === 'number' && Number.isFinite(days) && days >= 0) {
    return `Last updated ${days} day${days === 1 ? '' : 's'} ago`;
  }

  const file = details.file ?? details.path ?? details.file_path;
  if (typeof file === 'string' && file.trim()) {
    const rel = toRelativeEvidencePath(file);
    const lineRaw = details.line ?? details.line_number;
    const line = Number(lineRaw);
    return Number.isFinite(line) && line > 0 ? `${rel}:${line}` : rel;
  }

  if (typeof details.reason === 'string' && details.reason.trim()) {
    return scrubLocalPaths(details.reason);
  }

  return '';
}

function pushEvidenceRow(rows: EvidenceRow[], key: string, value: unknown, kind: EvidenceRow['kind'] = 'text'): void {
  const safeValue = scrubLocalPaths(value);
  if (!safeValue) return;
  rows.push({ key, value: safeValue, kind });
}

function fileLineValue(file: unknown, lineRaw: unknown, lineEndRaw: unknown): string {
  if (typeof file !== 'string' || !file.trim()) return '';
  const rel = toRelativeEvidencePath(file);
  const line = Number(lineRaw);
  const lineEnd = Number(lineEndRaw);
  if (!Number.isFinite(line) || line <= 0) return rel;
  return Number.isFinite(lineEnd) && lineEnd > line ? `${rel}:${line}-${lineEnd}` : `${rel}:${line}`;
}

function severityRank(statusType: FactorStatusType, severity: number): number {
  if (statusType !== 'issues') return 0;
  if (severity >= 0.7) return 3;
  if (severity >= 0.4) return 2;
  return 1;
}

function normalizeTitle(title: unknown): string {
  return String(title || '').trim().toLowerCase();
}

type FindingLevel = 'high' | 'medium' | 'low' | 'info';

function findingLevel(finding: LayerFinding | null | undefined): FindingLevel {
  const severity = finding?.severity;
  if (typeof severity === 'number') {
    if (severity >= 0.66) return 'high';
    if (severity >= 0.4) return 'medium';
    if (severity > 0) return 'low';
    return 'info';
  }
  const s = String(severity || '').toLowerCase();
  if (s === 'critical' || s === 'high') return 'high';
  if (s === 'moderate' || s === 'medium') return 'medium';
  if (s === 'low') return 'low';
  return 'info';
}

interface FindingStatus {
  status: 'High severity' | 'Issue' | 'Low' | 'Info';
  tone: FactorTone;
  severity: number;
}

function statusForFinding(finding: LayerFinding | null | undefined): FindingStatus {
  const level = findingLevel(finding);
  if (level === 'high') return { status: 'High severity', tone: 'bad', severity: 0.8 };
  if (level === 'medium') return { status: 'Issue', tone: 'warn', severity: 0.5 };
  if (level === 'low') return { status: 'Low', tone: 'neutral', severity: 0.2 };
  return { status: 'Info', tone: 'neutral', severity: 0 };
}

export function factorEvidenceDetails(factor: unknown): EvidenceRow[] {
  const details = detailsOf(factor);
  const rows: EvidenceRow[] = [];

  const permission = details.permission ?? details.permission_name ?? details.host_permission;
  pushEvidenceRow(rows, permission === details.host_permission ? 'Host permission' : 'Permission', permission);

  const hostPermission = details.hostPermission ?? details.host_permissions ?? details.host;
  if (hostPermission !== permission) pushEvidenceRow(rows, 'Host access', hostPermission);

  const highRiskPermissions = summarizeTokens([
    ...asStringArray(details.high_risk_permissions),
    ...asStringArray(details.unreasonable_permissions),
  ]);
  pushEvidenceRow(rows, 'Sensitive permissions', highRiskPermissions);

  const triggeredCombos = summarizeTokens([
    ...asStringArray(details.triggered_combos),
    ...asStringArray(details.combo),
    ...asStringArray(details.combination),
  ]);
  pushEvidenceRow(rows, 'Combination', triggeredCombos);

  const policyFlags = summarizeTokens(asStringArray(details.violations));
  pushEvidenceRow(rows, 'Policy flags', policyFlags);

  const manifestField = details.manifest_field ?? details.manifestField ?? details.field;
  pushEvidenceRow(rows, 'Manifest', manifestField);

  const ruleId = details.rule_id ?? details.ruleId;
  const rulepack = details.rulepack ?? details.rule_pack;
  if (rulepack || ruleId) {
    pushEvidenceRow(rows, 'Rule', rulepack ? `${String(rulepack)}${ruleId ? `::${String(ruleId)}` : ''}` : ruleId);
  }

  const file = details.file ?? details.path ?? details.file_path;
  const fileValue = fileLineValue(file, details.line ?? details.line_number, details.line_end ?? details.end_line);
  pushEvidenceRow(rows, 'File', fileValue);

  const snippet = details.snippet ?? details.code_snippet ?? details.sample_match;
  pushEvidenceRow(rows, 'Snippet', snippet, 'snippet');

  const analyzer = details.analyzer ?? details.coverage_analyzer;
  const coverageReason = details.coverage_reason ?? details.reason;
  if (analyzer || details.network_analysis_enabled === false) {
    pushEvidenceRow(
      rows,
      'Coverage',
      `${analyzer ? String(analyzer) : 'Analyzer'}${coverageReason ? ` - ${String(coverageReason)}` : details.network_analysis_enabled === false ? ' - network analysis was not available' : ''}`
    );
  } else if (coverageReason && rows.length === 0) {
    pushEvidenceRow(rows, 'Reason', coverageReason);
  }

  return rows;
}

export function findingEvidenceDetails(finding: LayerFinding | null | undefined): EvidenceRow[] {
  const evidence: LayerFindingEvidence = finding?.evidence || {};
  const rows: EvidenceRow[] = [];

  const fileValue = fileLineValue(
    evidence.filePath,
    evidence.lineStart ?? evidence.line,
    evidence.lineEnd
  );
  pushEvidenceRow(rows, 'File', fileValue);
  pushEvidenceRow(rows, 'Snippet', evidence.snippet, 'snippet');
  pushEvidenceRow(rows, 'Permission', evidence.permission);
  pushEvidenceRow(rows, 'Host access', evidence.hostPermission);
  pushEvidenceRow(rows, 'Manifest', evidence.manifestField);

  if (evidence.rulepack || evidence.ruleId) {
    pushEvidenceRow(rows, 'Rule', evidence.rulepack ? `${evidence.rulepack}${evidence.ruleId ? `::${evidence.ruleId}` : ''}` : evidence.ruleId);
  }
  pushEvidenceRow(rows, 'Reason', evidence.finalReason ?? evidence.reason ?? evidence.explanation);
  pushEvidenceRow(rows, 'Action', evidence.actionRequired);

  if (evidence.analyzer || evidence.kind === 'coverage') {
    pushEvidenceRow(rows, 'Coverage', `${evidence.analyzer || 'Analyzer'}${evidence.reason ? ` - ${evidence.reason}` : ''}`);
  }

  return rows;
}

/** One row of the Open Issues or Not Analyzed tab. */
export interface LayerModalRow {
  id: string;
  title: string;
  category: string;
  source: string;
  /** Factor rows only. */
  domain?: ReportDomainId;
  /** Factor rows only. */
  domainLabel?: string;
  status: string;
  statusType: FactorStatusType;
  tone: FactorTone;
  severity: number;
  evidence: string;
  evidenceRows: EvidenceRow[];
  /** Factor and finding rows; absent on gate rows. */
  description?: string;
  sortRank: number;
}

function factorIssueRow(item: HumanizedFactor, index: number): LayerModalRow {
  return {
    id: `factor-${normalizeTitle(item.label) || index}`,
    title: item.label,
    category: item.category,
    source: item.category,
    domain: item.domain,
    domainLabel: item.domainLabel,
    status: item.status,
    statusType: item.statusType,
    tone: item.tone,
    severity: item.severity,
    evidence: item.evidence,
    evidenceRows: factorEvidenceDetails(item.raw),
    description: item.desc,
    sortRank: severityRank(item.statusType, item.severity),
  };
}

function findingIssueRow(finding: LayerFinding, index: number): LayerModalRow {
  const status = statusForFinding(finding);
  const evidence: LayerFindingEvidence = finding?.evidence || {};
  const evidenceCaption = scrubLocalPaths(evidence.label || finding?.summary || '');
  return {
    id: `finding-${normalizeTitle(finding?.title) || index}`,
    title: finding?.displayTitle || finding?.title || 'Issue',
    category: finding?.category || finding?.layer || 'issue',
    source: finding?.category || evidence.kind || finding?.layer || 'Finding',
    status: status.status,
    statusType: 'issues',
    tone: status.tone,
    severity: status.severity,
    evidence: evidenceCaption,
    evidenceRows: findingEvidenceDetails(finding),
    description: scrubLocalPaths(finding?.summary || ''),
    sortRank: severityRank('issues', status.severity),
  };
}

function gateIssueRow(gate: LayerGateResult, index: number): LayerModalRow {
  const reasons: unknown[] = Array.isArray(gate?.reasons) ? gate.reasons : [];
  const rows: EvidenceRow[] = [];
  pushEvidenceRow(rows, 'Rule', gate?.gate_id);
  reasons.forEach((reason, idx) => pushEvidenceRow(rows, idx === 0 ? 'Reason' : 'Reason', reason));
  return {
    id: `gate-${gate?.gate_id || index}`,
    title: gate?.gate_id ? String(gate.gate_id).replace(/_/g, ' ') : 'Triggered gate',
    category: 'gate',
    source: 'Gate',
    status: gate?.decision || 'Issue',
    statusType: 'issues',
    tone: 'bad',
    severity: 0.8,
    evidence: scrubLocalPaths(reasons[0] || ''),
    evidenceRows: rows,
    sortRank: 3,
  };
}

export interface LayerModalAboutItem {
  id: string;
  text: string;
}

export interface LayerModalModel {
  /** Every humanized factor, in input order. */
  all: HumanizedFactor[];
  /** Open Issues tab: findings, then factor issues, then triggered gates, deduped by title, most severe first. */
  issues: LayerModalRow[];
  /** Not Analyzed tab. */
  notAnalyzed: LayerModalRow[];
  /** Cleared tab: humanized factors, alphabetical by label. */
  cleared: HumanizedFactor[];
  /** About tab: scrubbed layer reasons, empty ones dropped. */
  about: LayerModalAboutItem[];
}

export interface LayerModalInput {
  factors?: readonly LayerFactor[] | null;
  keyFindings?: readonly (LayerFinding | null | undefined)[] | null;
  gateResults?: readonly (LayerGateResult | null | undefined)[] | null;
  layerReasons?: readonly unknown[] | null;
  evidence?: EvidenceAvailability | null;
}

export function buildLayerModalModel({ factors = [], keyFindings = [], gateResults = [], layerReasons = [], evidence }: LayerModalInput = {}): LayerModalModel {
  const { all, issues, notAnalyzed, cleared } = triageFactors(factors, evidence);
  const issueRows: LayerModalRow[] = [];
  const seen = new Set<string>();

  (Array.isArray(keyFindings) ? keyFindings : [])
    .filter((finding): finding is LayerFinding => Boolean(finding && finding.title))
    .forEach((finding, index) => {
      const row = findingIssueRow(finding, index);
      const key = normalizeTitle(row.title);
      if (seen.has(key)) return;
      seen.add(key);
      issueRows.push(row);
    });

  issues.forEach((item, index) => {
    const row = factorIssueRow(item, index);
    const key = normalizeTitle(row.title);
    if (seen.has(key)) return;
    seen.add(key);
    issueRows.push(row);
  });

  (Array.isArray(gateResults) ? gateResults : [])
    .filter((gate): gate is LayerGateResult => Boolean(gate && gate.triggered))
    .forEach((gate, index) => {
      const row = gateIssueRow(gate, index);
      const key = normalizeTitle(row.title);
      if (seen.has(key)) return;
      seen.add(key);
      issueRows.push(row);
    });

  issueRows.sort((a, b) => (b.sortRank - a.sortRank) || (b.severity - a.severity));

  return {
    all,
    issues: issueRows,
    notAnalyzed: notAnalyzed.map(factorIssueRow),
    cleared,
    about: (Array.isArray(layerReasons) ? layerReasons : [])
      .map((reason, index) => ({ id: `reason-${index}`, text: scrubLocalPaths(reason) }))
      .filter((reason) => reason.text),
  };
}

interface FactorHumanInfo {
  label: string;
  category: string;
  desc: string;
}

const FACTOR_HUMAN: Record<string, FactorHumanInfo> = {
  SAST:                 { label: 'Code Safety',           category: 'code',   desc: 'Scans source code for known vulnerability patterns' },
  Obfuscation:          { label: 'Hidden Code',           category: 'code',   desc: 'Detects deliberately obscured or unreadable code' },
  Manifest:             { label: 'Extension Config',      category: 'code',   desc: 'Validates security settings in the extension manifest' },
  ChromeStats:          { label: 'Threat Intel',          category: 'threat', desc: 'Analyzes available store reputation signals' },
  Webstore:             { label: 'Store Reputation',      category: 'trust',  desc: 'Chrome Web Store ratings and user reviews' },
  Maintenance:          { label: 'Publisher update age',   category: 'trust',  desc: 'How recently the extension was updated by its developer' },
  PermissionsBaseline:  { label: 'Permission Risk',       category: 'access', desc: 'Evaluates the sensitivity of requested browser permissions' },
  PermissionCombos:     { label: 'Dangerous Combos',      category: 'access', desc: 'Flags risky permission combinations or broad-access capability signals' },
  NetworkExfil:         { label: 'Data Sharing',          category: 'data',   desc: 'Detects if data is sent to external servers' },
  CaptureSignals:       { label: 'Screen Capture',        category: 'data',   desc: 'Checks for screen or tab recording capabilities' },
  ToSViolations:        { label: 'Potential Policy Issue', category: 'policy', desc: 'Surfaces potential Chrome Web Store policy issues from governance evidence' },
  Consistency:          { label: 'Behavior Match',        category: 'policy', desc: 'Compares stated purpose vs actual behavior' },
  DisclosureAlignment:  { label: 'Disclosure Accuracy',   category: 'policy', desc: 'Validates privacy policy against actual data collection' },
};

// ---------------------------------------------------------------------------
// Report domain classification (PRESENTATION ONLY).
//
// The scoring engine groups factors into Security / Privacy / Governance
// scoring LAYERS (backend src/extension_shield/scoring/weights.py). For the
// report we present a concept-first grouping so reputation / maintenance
// context does not read as direct technical-security evidence. This is a
// display lens only: it never changes a score, weight, cap, or verdict. Each
// factor's scoring home is unchanged — e.g. Webstore / ChromeStats /
// Maintenance are still scored inside the Security layer but are presented
// here under "Reputation & Maintenance Context".
// ---------------------------------------------------------------------------

export const REPORT_DOMAIN = {
  TECHNICAL_SECURITY: 'technical-security',
  PRIVACY_DATA_ACCESS: 'privacy-data-access',
  GOVERNANCE_POLICY: 'governance-policy',
  REPUTATION_MAINTENANCE: 'reputation-maintenance',
  COVERAGE_CONFIDENCE: 'coverage-confidence',
} as const;

export type ReportDomainId = (typeof REPORT_DOMAIN)[keyof typeof REPORT_DOMAIN];

export interface ReportDomainMeta {
  id: ReportDomainId;
  label: string;
  shortLabel: string;
  question: string;
  note?: string;
}

// Ordered domain metadata. `shortLabel` is the compact chip label (kept
// distinct from the Security/Privacy/Governance layer-card titles). `note` is
// an advisory caption shown where the domain's signals appear.
export const REPORT_DOMAINS: ReportDomainMeta[] = [
  {
    id: REPORT_DOMAIN.TECHNICAL_SECURITY,
    label: 'Technical Security',
    shortLabel: 'Technical Security',
    question: 'Did the code, package, or manifest show technical risk?',
  },
  {
    id: REPORT_DOMAIN.PRIVACY_DATA_ACCESS,
    label: 'Privacy & Data Access',
    shortLabel: 'Privacy & Data',
    question: 'What user data can this extension access, capture, or transmit?',
  },
  {
    id: REPORT_DOMAIN.GOVERNANCE_POLICY,
    label: 'Governance / Policy / Disclosure',
    shortLabel: 'Governance / Policy',
    question: 'Does the declared purpose, disclosure, and policy posture match what it can do?',
  },
  {
    id: REPORT_DOMAIN.REPUTATION_MAINTENANCE,
    label: 'Reputation & Maintenance Context',
    shortLabel: 'Reputation',
    question: 'What context affects trust, freshness, and review priority?',
    note: 'Context signal — informs confidence, not a standalone verdict.',
  },
  {
    id: REPORT_DOMAIN.COVERAGE_CONFIDENCE,
    label: 'Coverage & Confidence',
    shortLabel: 'Coverage',
    question: 'How complete was the scan, and where should you be cautious?',
  },
];

const REPORT_DOMAIN_BY_ID = REPORT_DOMAINS.reduce<Record<string, ReportDomainMeta>>((acc, d) => {
  acc[d.id] = d;
  return acc;
}, {});

// Explicit factor -> domain map. Reuses the FACTOR_HUMAN categories, with the
// two overrides the category alone cannot express:
//   - ChromeStats (category 'threat') is reputation / threat-intel CONTEXT.
const FACTOR_DOMAIN: Record<string, ReportDomainId> = {
  SAST: REPORT_DOMAIN.TECHNICAL_SECURITY,
  Obfuscation: REPORT_DOMAIN.TECHNICAL_SECURITY,
  Manifest: REPORT_DOMAIN.TECHNICAL_SECURITY,
  PermissionsBaseline: REPORT_DOMAIN.PRIVACY_DATA_ACCESS,
  PermissionCombos: REPORT_DOMAIN.PRIVACY_DATA_ACCESS,
  NetworkExfil: REPORT_DOMAIN.PRIVACY_DATA_ACCESS,
  CaptureSignals: REPORT_DOMAIN.PRIVACY_DATA_ACCESS,
  ToSViolations: REPORT_DOMAIN.GOVERNANCE_POLICY,
  Consistency: REPORT_DOMAIN.GOVERNANCE_POLICY,
  DisclosureAlignment: REPORT_DOMAIN.GOVERNANCE_POLICY,
  Webstore: REPORT_DOMAIN.REPUTATION_MAINTENANCE,
  ChromeStats: REPORT_DOMAIN.REPUTATION_MAINTENANCE,
  Maintenance: REPORT_DOMAIN.REPUTATION_MAINTENANCE,
};

// Fallback for an unknown factor: map its FACTOR_HUMAN category to a domain.
const CATEGORY_DOMAIN: Record<string, ReportDomainId> = {
  code: REPORT_DOMAIN.TECHNICAL_SECURITY,
  threat: REPORT_DOMAIN.TECHNICAL_SECURITY,
  access: REPORT_DOMAIN.PRIVACY_DATA_ACCESS,
  data: REPORT_DOMAIN.PRIVACY_DATA_ACCESS,
  policy: REPORT_DOMAIN.GOVERNANCE_POLICY,
  trust: REPORT_DOMAIN.REPUTATION_MAINTENANCE,
  coverage: REPORT_DOMAIN.COVERAGE_CONFIDENCE,
};

/**
 * Resolve a factor (or factor name) to its report-domain metadata. Explicit
 * factor map first, then the factor's FACTOR_HUMAN category, then Technical
 * Security as a safe default. Presentation only — never affects any score.
 */
export function domainForFactor(factorOrName: string | Partial<LayerFactor> | null | undefined): ReportDomainMeta {
  const name = typeof factorOrName === 'string' ? factorOrName : factorOrName?.name;
  let id = name == null ? undefined : FACTOR_DOMAIN[name];
  if (!id) {
    const category = name == null ? undefined : FACTOR_HUMAN[name]?.category;
    id = (category == null ? undefined : CATEGORY_DOMAIN[category]) || REPORT_DOMAIN.TECHNICAL_SECURITY;
  }
  // Always defined for the ids above; the JS read the same plain-object map.
  return REPORT_DOMAIN_BY_ID[id] as ReportDomainMeta;
}

// Which shared coverage/evidence source (from resolveEvidenceAvailability) each
// factor depends on. When that source is unavailable the factor could not have
// been evaluated, so it reads "Not analyzed", never "Clear". Presentation only;
// factor OWNERSHIP and scoring are unchanged. NetworkExfil is intentionally
// absent — it carries its own explicit did-not-run flag (below).
const FACTOR_EVIDENCE: Record<string, string> = {
  SAST: 'code',
  Obfuscation: 'code',
  ChromeStats: 'threatIntel',
  Webstore: 'listing',
  Maintenance: 'listing',
  Manifest: 'manifest',
  PermissionsBaseline: 'manifest',
  PermissionCombos: 'manifest',
  CaptureSignals: 'manifest',
  ToSViolations: 'manifest',
  Consistency: 'manifest',
  DisclosureAlignment: 'manifest',
};

/**
 * A check whose underlying analysis did not run has no coverage and must not be
 * shown as "Clear" (that overstates certainty).
 *
 * Signals, in order:
 *  1. explicit per-analyzer did-not-run flags the payload already carries
 *     (network_analysis_enabled and SAST files);
 *  2. ChromeStats has confidence 0 when the analyzer produced no usable result;
 *  3. (opt-in) the shared evidence-availability map from
 *     resolveEvidenceAvailability — the SAME coverage the Analyzer Coverage
 *     section reports. When provided, a factor whose required evidence source
 *     was unavailable is "Not analyzed". Omitting it preserves the legacy,
 *     signal-only behavior so existing callers are unaffected.
 */
export function isNotAnalyzed(factor: unknown, evidence?: EvidenceAvailability | null): boolean {
  if (!factor || typeof factor !== 'object') return false;
  const f = factor as Rec;
  const details: Rec = (f.details && typeof f.details === 'object') ? (f.details as Rec) : {};
  // Network/exfil analyzer explicitly reports it did not run.
  if (details.network_analysis_enabled === false) return true;
  // SAST analyzed no code (minified/bundled-only, or the download failed):
  // 0 files scanned and nothing deduped means it could not clear code safety.
  if (f.name === 'SAST' && Number(details.files_scanned) === 0 && !details.deduped_findings) return true;
  // Engine no-coverage sentinel: the ChromeStats normalizer emits
  // confidence 0 when the analyzer had no usable result (e.g. package missing).
  if (f.name === 'ChromeStats' && f.confidence === 0) return true;
  // Coverage-derived: required evidence source was unavailable.
  if (evidence && typeof evidence === 'object') {
    const need = typeof f.name === 'string' ? FACTOR_EVIDENCE[f.name] : undefined;
    if (need && evidence[need] === false) return true;
  }
  return false;
}

export type FactorStatus = 'High severity' | 'Caution' | 'Issue' | 'Not analyzed' | 'Clear';

/** A factor mapped to its presentation status (humanizeFactor output). */
export interface HumanizedFactor extends FactorHumanInfo {
  domain: ReportDomainId;
  domainLabel: string;
  status: FactorStatus;
  statusType: FactorStatusType;
  tone: FactorTone;
  severity: number;
  evidence: string;
  raw: LayerFactor;
}

/**
 * Map a factor to a truthful presentation status:
 *  - issues:  the check ran and found something material (severity >= 0.4).
 *             tone splits high (>= 0.7 -> bad/red) vs moderate (warn/amber).
 *  - unknown: the check could not run -> "Not analyzed" (never "Clear").
 *  - clear:   the check ran and found nothing material.
 */
export function humanizeFactor(factor: LayerFactor, evidence?: EvidenceAvailability | null): HumanizedFactor {
  const info: FactorHumanInfo = FACTOR_HUMAN[factor.name] || {
    label: factor.name,
    category: 'other',
    desc: '',
  };
  const domain = domainForFactor(factor);
  const severity = factor.severity ?? 0;
  // Publisher update age is a trust/caution signal, not a code-safety finding.
  // It must never present as standalone "High severity" — cap it at an advisory
  // "Caution" (amber) even when its raw severity is high (e.g. >365 days old).
  const isAdvisoryTrust = factor.name === 'Maintenance';
  let status: FactorStatus, statusType: FactorStatusType, tone: FactorTone;
  if (severity >= 0.4) {
    const isHigh = severity >= 0.7 && !isAdvisoryTrust;
    tone = isHigh ? 'bad' : 'warn';
    status = isHigh ? 'High severity' : isAdvisoryTrust ? 'Caution' : 'Issue';
    // Publisher update age below the key-finding threshold (0.6, matching
    // buildKeyFindings in normalizeScanResult) is routine context, not an open
    // issue. Keep the "Caution" label but do not count it among issues, so the
    // modal agrees with the card / Issue Overview / Key Findings, which all
    // exclude it. At >= 0.6 (>180 days) it remains a visible caution.
    statusType = (isAdvisoryTrust && severity < 0.6) ? 'clear' : 'issues';
  } else if (isNotAnalyzed(factor, evidence)) {
    statusType = 'unknown';
    tone = 'neutral';
    status = 'Not analyzed';
  } else {
    statusType = 'clear';
    tone = 'good';
    status = 'Clear';
  }
  return {
    ...info,
    domain: domain.id,
    domainLabel: domain.shortLabel,
    status,
    statusType,
    tone,
    severity,
    evidence: factorEvidenceCaption(factor),
    raw: factor,
  };
}

export interface TriagedFactors {
  all: HumanizedFactor[];
  issues: HumanizedFactor[];
  notAnalyzed: HumanizedFactor[];
  cleared: HumanizedFactor[];
}

/**
 * Triage a layer's factors into severity tiers for display:
 * issues (most severe first) -> not analyzed -> cleared (alphabetical).
 * Keeping this pure makes the "issues first / not-analyzed distinct" ordering testable.
 */
export function triageFactors(factors: readonly LayerFactor[] | null = [], evidence?: EvidenceAvailability | null): TriagedFactors {
  const humanised = (factors || []).map((factor) => humanizeFactor(factor, evidence));
  return {
    all: humanised,
    issues: humanised
      .filter((i) => i.statusType === 'issues')
      .sort((a, b) => b.severity - a.severity),
    notAnalyzed: humanised.filter((i) => i.statusType === 'unknown'),
    cleared: humanised
      .filter((i) => i.statusType === 'clear')
      .sort((a, b) => a.label.localeCompare(b.label)),
  };
}
