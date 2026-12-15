/**
 * reportDisplay — pure presentation helpers for the scan report page.
 *
 * These functions turn the existing scan-result payload (governance_bundle,
 * scoring_v2, signal_pack, metadata) into the calm, evidence-backed
 * display model the redesign needs. They invent no backend fields: every value
 * is read from data the API already returns, and missing data yields an honest
 * fallback state rather than an over-confident one.
 *
 * The verdict (ALLOW / NEEDS_REVIEW / BLOCK) is the single source of truth for
 * every badge, headline, and summary line — never "Safe" once a verdict is
 * NEEDS_REVIEW or BLOCK.
 */

import { readCoverageStatus } from './scanDecision';

type Rec = Record<string, unknown>;

/** True for anything JS lets you read properties from as an object. */
function isObjectLike(value: unknown): value is Rec {
  return (typeof value === 'object' && value !== null) || typeof value === 'function';
}

/**
 * `value.key` as plain JS reads it, without throwing on null/undefined. A
 * primitive has none of the payload fields read here, so it yields undefined.
 */
function prop(value: unknown, key: string): unknown {
  return isObjectLike(value) ? value[key] : undefined;
}

export type VerdictKey = 'ALLOW' | 'BLOCK' | 'NEEDS_REVIEW';
export type Tone = 'good' | 'warn' | 'bad' | 'info' | 'neutral';

/** Normalize any decision string to one of the three canonical verdicts. */
export function normalizeVerdictKey(decision: unknown): VerdictKey | null {
  const d = String(decision || '').toUpperCase();
  if (d === 'ALLOW' || d === 'SAFE' || d === 'PASS') return 'ALLOW';
  if (d === 'BLOCK' || d === 'BLOCKED' || d === 'FAIL') return 'BLOCK';
  if (d === 'WARN' || d === 'NEEDS_REVIEW' || d === 'REVIEW') return 'NEEDS_REVIEW';
  return null;
}

export interface VerdictDisplay {
  key: VerdictKey | null;
  label: string;
  tone: Tone;
  headline: string;
  body: string;
}

/**
 * Verdict-first hero copy. Single source of truth for the badge label, headline,
 * and body across the whole page. Copy is evidence-backed and never fear-based.
 * An unavailable decision has its own display state.
 */
export function resolveVerdictDisplay(decision: unknown): VerdictDisplay {
  const key = normalizeVerdictKey(decision);
  switch (key) {
    case 'ALLOW':
      return {
        key,
        label: 'ALLOW',
        tone: 'good',
        headline: 'Allowed, limited to the checks performed.',
        body:
          'Static analysis covered every code unit in this build and found no blocking issue. ' +
          'Network behavior and threat-intelligence reputation were not assessed. ' +
          'Review permissions and updates over time.',
      };
    case 'BLOCK':
      return {
        key,
        label: 'BLOCK',
        tone: 'bad',
        headline: 'Block recommended.',
        body:
          'The decision for this scan is to block. Review the reasons before using this extension.',
      };
    case 'NEEDS_REVIEW':
      return {
        key: 'NEEDS_REVIEW',
        label: 'NEEDS REVIEW',
        tone: 'warn',
        headline: 'Review recommended before installing.',
        body:
          'We found issues that need your attention or had limited visibility into ' +
          'the extension. Review the findings and evidence before deciding to install ' +
          'or continue using it.',
      };
    default:
      return {
        key: null,
        label: 'DECISION UNAVAILABLE',
        tone: 'neutral',
        headline: 'Decision unavailable.',
        body: 'The API did not return a verdict for this scan. Review the available evidence.',
      };
  }
}

export type CoverageState =
  | 'full'
  | 'scanned'
  | 'partial'
  | 'limited'
  | 'not_run'
  | 'failed'
  | 'no_code_scanned';

export type AnalyzerKey = 'sast' | 'network' | 'listing' | 'chromestats';

/** Map a coverage state to its user-facing label and color tone (design §3). */
const COVERAGE_STATES: Record<CoverageState, { label: string; tone: Tone }> = {
  full: { label: 'Full coverage', tone: 'good' },
  // "scanned" = the analyzer completed on the files it saw, but the payload does
  // not prove it covered every scannable file — so we never claim "Full coverage".
  scanned: { label: 'Scan completed', tone: 'good' },
  partial: { label: 'Partial coverage', tone: 'warn' },
  limited: { label: 'Limited coverage', tone: 'warn' },
  not_run: { label: 'Not run', tone: 'neutral' },
  failed: { label: 'Failed', tone: 'bad' },
  no_code_scanned: { label: 'No code scanned', tone: 'info' },
};

export interface AnalyzerCoverageRow {
  key: AnalyzerKey;
  label: string;
  whatItChecks: string;
  state: CoverageState;
  coverageLabel: string;
  tone: Tone;
  statusText: string;
  lastUpdated: unknown;
}

function coverageRow(
  key: AnalyzerKey,
  label: string,
  whatItChecks: string,
  state: CoverageState,
  statusText: string,
  lastUpdated: unknown,
  coverageLabelOverride?: string,
): AnalyzerCoverageRow {
  const meta = COVERAGE_STATES[state] || COVERAGE_STATES.not_run;
  return {
    key,
    label,
    whatItChecks,
    state,
    coverageLabel: coverageLabelOverride || meta.label,
    tone: meta.tone,
    statusText,
    lastUpdated: lastUpdated || null,
  };
}

const num = (v: unknown): number => {
  const n = Number(v);
  return Number.isFinite(n) ? n : 0;
};

/**
 * Per-analyzer coverage rows for the Analyzer Coverage section. Reads only
 * existing payload fields. Honest by construction: an analyzer that did not run
 * is "Not run" (never implied clean), a SAST scan of 0 files is "No code
 * scanned" (explicitly not "clean"), and a crashed analyzer is "Failed".
 */
export function resolveAnalyzerCoverage(raw: unknown): AnalyzerCoverageRow[] {
  if (!raw || typeof raw !== 'object') return [];
  const payload = raw as Rec;
  const sp = (payload.governance_bundle && prop(payload.governance_bundle, 'signal_pack')) || payload.signal_pack || {};
  const lastUpdated = payload.timestamp || payload.scanned_at || null;
  const rows: AnalyzerCoverageRow[] = [];

  // --- SAST (primary code analyzer) ---------------------------------------
  const sast = prop(sp, 'sast') || payload.sast_results || null;
  {
    const checks = 'Code patterns, security anti-patterns, risky functions';
    // The API says whether saved coverage still counts (code_coverage.status).
    // Coverage recorded by an older code inventory may have missed code, so it
    // is "outdated", not complete.
    const coverageState = sast ? readCoverageStatus(raw, sast) : null;
    const codeFiles = num(prop(sast, 'code_files'));
    const unanalyzed = num(prop(sast, 'unanalyzed_files'));
    const plural = (n: number) => `${n} code unit${n === 1 ? '' : 's'}`;
    if (!sast) {
      rows.push(coverageRow('sast', 'SAST', checks, 'not_run',
        'Analyzer did not run at scan time.', lastUpdated));
    } else if (prop(sast, 'scan_error') || coverageState === 'failed') {
      rows.push(coverageRow('sast', 'SAST', checks, 'failed',
        'Analyzer encountered an error; results unavailable.', lastUpdated));
    } else if (coverageState === 'complete') {
      rows.push(coverageRow('sast', 'SAST', checks, 'full',
        `Analyzed every code unit in the package (${plural(codeFiles)}).`, lastUpdated,
        `Analyzed ${codeFiles} of ${codeFiles} code units`));
    } else if (coverageState === 'outdated') {
      rows.push(coverageRow('sast', 'SAST', checks, 'scanned',
        'Coverage was recorded by an older code inventory. A rescan is needed to confirm every code unit was analyzed.',
        lastUpdated, 'Rescan needed'));
    } else if (coverageState === 'partial') {
      rows.push(coverageRow('sast', 'SAST', checks, 'partial',
        `${plural(unanalyzed)} of ${codeFiles} were not analyzed, so the code cannot be cleared.`,
        lastUpdated, `Analyzed ${codeFiles - unanalyzed} of ${codeFiles} code units`));
    } else if (coverageState === 'no_code') {
      rows.push(coverageRow('sast', 'SAST', checks, 'no_code_scanned',
        'No JavaScript or WebAssembly files were found in the package.', lastUpdated));
    } else if (coverageState === 'not_analyzed') {
      rows.push(coverageRow('sast', 'SAST', checks, 'no_code_scanned',
        `None of the package's ${plural(codeFiles)} were analyzed. This does not mean the code is clean.`,
        lastUpdated));
    } else {
      const files = num(prop(sast, 'files_scanned') ?? prop(sast, 'filesScanned'));
      if (files <= 0) {
        rows.push(coverageRow('sast', 'SAST', checks, 'no_code_scanned',
          'SAST analyzed 0 files. This does not mean the code is clean.', lastUpdated));
      } else {
        // Older scans did not record the package's total code-file count, so we
        // report what was done ("Analyzed N files") rather than claiming
        // "Full coverage" the payload cannot prove.
        rows.push(coverageRow('sast', 'SAST', checks, 'scanned',
          'Completed on scanned files. This scan did not record whether every code unit was analyzed.',
          lastUpdated,
          `Analyzed ${files} file${files === 1 ? '' : 's'}`));
      }
    }
  }

  // Independent network/exfiltration coverage is explicit in the saved signal pack.
  rows.push(prop(prop(sp, 'network'), 'enabled') === true
    ? coverageRow('network', 'Network / exfiltration', 'Network behavior and exfiltration patterns',
      'scanned', 'Network analysis results available.', lastUpdated)
    : coverageRow('network', 'Network / exfiltration', 'Network behavior and exfiltration patterns',
      'not_run', 'Not assessed. This scan does not analyze network behavior.', lastUpdated));

  // --- Chrome Web Store listing -------------------------------------------
  {
    const checks = 'Permissions, metadata, store compliance';
    const md = payload.metadata || {};
    const hasListing = prop(md, 'user_count') != null || prop(md, 'rating') != null || prop(md, 'version') != null;
    if (hasListing) {
      rows.push(coverageRow('listing', 'Chrome Web Store', checks, 'full',
        'Listing data captured.', lastUpdated));
    } else if (payload.url) {
      rows.push(coverageRow('listing', 'Chrome Web Store', checks, 'limited',
        'Some listing fields could not be retrieved.', lastUpdated));
    } else {
      rows.push(coverageRow('listing', 'Chrome Web Store', checks, 'not_run',
        'Listing was not retrieved at scan time.', lastUpdated));
    }
  }

  // --- ChromeStats (only shown if the payload carries it) -----------------
  {
    const cs = prop(sp, 'chromestats') || prop(sp, 'chrome_stats') || prop(payload.metadata, 'chrome_stats') || null;
    const checks = 'Install trends, ratings history, developer signals';
    const nonEmpty = (o: unknown): o is Rec => Boolean(o) && typeof o === 'object' && Object.keys(o as object).length > 0;
    const csHasData = nonEmpty(cs);
    // A default/empty ChromeStats object (enabled but no indicators, zero risk
    // score, empty trends/patterns) carries NO signal — it must not read as
    // "Full coverage".
    const csMeaningful = csHasData && (
      (Array.isArray(cs.risk_indicators) && cs.risk_indicators.length > 0) ||
      num(cs.total_risk_score) > 0 ||
      nonEmpty(cs.install_trends) ||
      nonEmpty(cs.rating_patterns) ||
      nonEmpty(cs.developer_reputation)
    );
    if (csHasData && cs.enabled !== false && csMeaningful) {
      rows.push(coverageRow('chromestats', 'ChromeStats', checks, 'full',
        'Signals available.', lastUpdated));
    } else if (csHasData && cs.enabled !== false) {
      rows.push(coverageRow('chromestats', 'ChromeStats', checks, 'not_run',
        'No additional ChromeStats signals.', lastUpdated));
    } else {
      rows.push(coverageRow('chromestats', 'ChromeStats', checks, 'not_run',
        'Analyzer did not run at scan time.', lastUpdated));
    }
  }

  return rows;
}

// Analyzer-coverage states that mean the analyzer produced a usable result the
// report may lean on. Anything else (not_run / failed / limited / no_code_scanned)
// is a coverage GAP, never evidence of a clean result. Kept in sync with the
// COVERAGE_STATES the Analyzer Coverage section renders.
const PRODUCTIVE_COVERAGE_STATES = new Set<CoverageState | undefined>(['full', 'scanned', 'partial']);

export interface EvidenceAvailability {
  code: boolean;
  network: boolean;
  threatIntel: boolean;
  listing: boolean;
  manifest: boolean;
}

/**
 * Which underlying evidence each scoring factor actually needs. Presentation
 * only — used to decide "Cleared" vs "Not analyzed" from the SAME coverage the
 * Analyzer Coverage section reports (never a new/parallel classifier).
 */
export function resolveEvidenceAvailability(raw: unknown): EvidenceAvailability {
  if (!raw || typeof raw !== 'object') {
    // No payload: assume nothing is missing so callers fall back to their own
    // per-factor signals rather than mass-marking everything "Not analyzed".
    return { code: true, network: true, threatIntel: true, listing: true, manifest: true };
  }
  const payload = raw as Rec;

  const stateByKey: Partial<Record<string, CoverageState>> = {};
  resolveAnalyzerCoverage(raw).forEach((row) => { stateByKey[row.key] = row.state; });
  const productive = (key: AnalyzerKey) => PRODUCTIVE_COVERAGE_STATES.has(stateByKey[key]);

  // Store listing presence uses the EXACT check the Coverage section's listing
  // row uses (see resolveAnalyzerCoverage), so the two never disagree.
  const md: Rec = (payload.metadata && typeof payload.metadata === 'object') ? payload.metadata as Rec : {};
  const hasListing = md.user_count != null || md.rating != null || md.version != null;

  // A parsed manifest is the minimum evidence for manifest/permission/governance
  // factors. An empty {} (download/extract failed) carries none.
  const manifest: Rec = (payload.manifest && typeof payload.manifest === 'object') ? payload.manifest as Rec : {};
  const hasManifest = Boolean(
    manifest.manifest_version != null ||
    manifest.name != null ||
    manifest.version != null ||
    Array.isArray(manifest.permissions) ||
    Array.isArray(manifest.host_permissions)
  );

  return {
    code: productive('sast'),
    network: productive('network'),
    threatIntel: productive('chromestats'),
    listing: hasListing,
    manifest: hasManifest,
  };
}

export interface ScanAvailability {
  available: boolean;
  unavailable: boolean;
  reason: string | null;
}

/**
 * Decide whether a scan result represents an extension we could actually
 * analyze. A definitively UNAVAILABLE extension — acquisition failed AND no real
 * evidence of any kind was captured — must not render a normal scored report
 * (the recompute-on-read still emits an insufficient-data score, but that score
 * describes nothing). A failed scan that DID capture real evidence (e.g. the
 * store listing) is a legitimate partial report and stays available.
 *
 * Derived entirely from existing payload fields + the shared coverage adapter;
 * never mutates and never invents a verdict. A valid/`completed` scan (even a
 * historical one being served) is always available.
 */
export function resolveScanAvailability(raw: unknown): ScanAvailability {
  if (!raw || typeof raw !== 'object') {
    return { available: true, unavailable: false, reason: null };
  }
  const payload = raw as Rec;
  const acquisitionFailed = String(payload.status || '').toLowerCase() === 'failed';
  const ev = resolveEvidenceAvailability(raw);
  const hasAnyEvidence = ev.code || ev.network || ev.threatIntel || ev.listing || ev.manifest;
  const unavailable = acquisitionFailed && !hasAnyEvidence;
  const rawReason = typeof payload.error === 'string' ? payload.error.trim() : '';
  return {
    available: !unavailable,
    unavailable,
    reason: unavailable
      ? (rawReason || 'The extension package and store listing could not be retrieved.')
      : null,
  };
}

export interface StoreStatus {
  status: string;
  unavailable: boolean;
  reason: string | null;
}

/**
 * Chrome Web Store liveness (Part 4): read the additive `store_status` metadata the
 * API attaches (never a scoring field). An extension the Store now reports
 * unavailable must render the unavailable state even when a valid historical scan
 * exists. Availability only — it never reads or changes any score. Only a confirmed
 * `unavailable` gates the UI; `available` / `unknown` / missing render normally.
 */
export function resolveStoreStatus(raw: unknown): StoreStatus {
  const s = raw && typeof raw === 'object' ? (raw as Rec).store_status : null;
  const record = s && typeof s === 'object' ? s as Rec : null;
  const status = (record && typeof record.status === 'string') ? record.status : 'unknown';
  return {
    status,
    unavailable: status === 'unavailable',
    reason: (record && typeof record.reason === 'string') ? record.reason : null,
  };
}

export type SeverityLevel = 'high' | 'medium' | 'low' | 'info';

/** Compact severity band from a finding's severity (string level or 0..1 number). */
export function findingSeverityLevel(finding: unknown): SeverityLevel {
  const s = finding == null ? undefined : (typeof finding === 'object' ? (finding as Rec).severity : finding);
  if (typeof s === 'number') {
    if (s >= 0.66) return 'high';
    if (s >= 0.4) return 'medium';
    if (s > 0) return 'low';
    return 'info';
  }
  const str = String(s || '').toLowerCase();
  if (str === 'high' || str === 'critical') return 'high';
  if (str === 'medium' || str === 'moderate') return 'medium';
  if (str === 'low') return 'low';
  return 'info';
}

/** Human severity label — "High Severity", not "High Risk" (design §4). */
export function severityLabel(level: unknown): string {
  switch (level) {
    case 'high': return 'High Severity';
    case 'medium': return 'Medium Severity';
    case 'low': return 'Low Severity';
    default: return 'Info';
  }
}

/** Short pill label for a severity level. */
export function severityBadge(level: unknown): string {
  switch (level) {
    case 'high': return 'HIGH';
    case 'medium': return 'MEDIUM';
    case 'low': return 'LOW';
    default: return 'INFO';
  }
}

/** Tone for a severity level (drives color). */
export function severityTone(level: unknown): Tone {
  switch (level) {
    case 'high': return 'bad';
    case 'medium': return 'warn';
    case 'low': return 'neutral';
    default: return 'info';
  }
}

/** Categorize a finding for the Key Findings "category" column. */
export function findingCategory(finding: unknown): string {
  const title = String(prop(finding, 'title') || '').toLowerCase();
  const layer = String(prop(finding, 'layer') || '').toLowerCase();
  if (/network|external|endpoint|server|domain|exfil|request|beacon/.test(title)) return 'Network';
  if (/permission|host|<all_urls>|access/.test(title)) return 'Permissions';
  if (/code|script|sast|static|obfuscat|eval|remote/.test(title)) return 'Code';
  if (layer === 'privacy') return 'Privacy';
  if (layer === 'governance') return 'Governance';
  if (layer === 'security') return 'Security';
  return 'General';
}

/**
 * Calm, precise finding title. Prefers neutral evidence wording over speculative
 * threat language (design §4): "External network requests detected" instead of
 * "Potential C2 beacons", and "code patterns that need review" instead of
 * generic scary code-safety claims. Only rewrites known speculative phrasings.
 */
export function preciseFindingTitle(title: unknown): string {
  const t = String(title || '').trim();
  if (!t) return t;
  if (/\b(c2|command[- ]?and[- ]?control|beacons?)\b/i.test(t)) {
    return 'External network requests detected';
  }
  if (/steganograph/i.test(t)) {
    return 'Image data handling flagged for review';
  }
  if (/^\s*code safety\s*$/i.test(t)) {
    return 'Code patterns need review';
  }
  if (/malicious code|dangerous code|code is (unsafe|malicious)/i.test(t)) {
    return 'Static analysis found code patterns that need review';
  }
  return t;
}

/**
 * Grammatical label for a resolvable-evidence count. Uses "item"/"items" (never
 * "evidences"), and states plainly when a finding has no openable evidence.
 */
export function evidenceCountLabel(count: unknown): string {
  const n = Number(count) || 0;
  if (n <= 0) return 'Evidence not linked';
  return `${n} evidence ${n === 1 ? 'item' : 'items'}`;
}

/**
 * Resolve the evidence label shown on a Key Findings row (display only).
 *
 * Precedence:
 *  - resolvable evidence IDs (count > 0) -> the existing openable count label
 *    (the "View evidence" button is gated on the same count, unchanged).
 *  - else structured finding.evidence:
 *      available + label -> "Evidence: <label>"
 *      otherwise (available:false, or present but unlabelled) -> a plain
 *      summary/reason-only label, not placeholder text
 *  - else (no IDs and no structured evidence) -> "Evidence not linked".
 *
 * Never generates a new label — it only selects the existing finding.evidence.label.
 */
export function resolveFindingEvidenceLabel(finding: unknown, evidenceCount: unknown): string {
  const n = Number(evidenceCount) || 0;
  if (n > 0) return evidenceCountLabel(n);
  const ev = finding && prop(finding, 'evidence');
  const label = prop(ev, 'label');
  if (ev && prop(ev, 'available') === true && label) return `Evidence: ${label as string}`;
  if (ev && prop(ev, 'available') === true) return 'Based on reported reason only';
  if (ev) return 'Based on summary only';
  return evidenceCountLabel(0);
}

export interface IssueOverview {
  high: number;
  medium: number;
  low: number;
  info: number;
  total: number;
}

/**
 * Issue Overview counts by severity from a list of findings. Info stays 0 unless
 * findings are explicitly informational. Total is the sum of all buckets.
 */
export function resolveIssueOverview(findings: unknown): IssueOverview {
  const counts: Record<SeverityLevel, number> = { high: 0, medium: 0, low: 0, info: 0 };
  (Array.isArray(findings) ? findings as unknown[] : []).forEach((f) => {
    counts[findingSeverityLevel(f)] += 1;
  });
  return { ...counts, total: counts.high + counts.medium + counts.low + counts.info };
}

/** Title-case an unknown authority token as a readable fallback. */
function humanizeAuthorityToken(authority: unknown): string {
  return String(authority || '')
    .replace(/_/g, ' ')
    .replace(/\b\w/g, (ch) => ch.toUpperCase())
    .trim();
}

export interface DecisionAuthorityContext {
  coverageCapApplied?: boolean;
  ruleId?: string | null;
  rulepack?: string | null;
  gate?: string | null;
}

/**
 * Explain WHICH authority produced the final verdict, in one plain sentence.
 *
 * The backend Decision Authority (src/extension_shield/scoring/decision.py)
 * resolves the verdict through a fixed precedence chain; this surfaces that
 * precedence to the reader so a governance-rule or coverage-driven review is
 * never mistaken for a technical-security or reputation finding. Display only.
 *
 * A reputation/maintenance signal is never an authority in the chain, so it can
 * never be rendered here as the decision basis.
 *
 * Returns a rich sentence for a known authority, or `null` for an unrecognized
 * token (callers fall back to a humanized label).
 */
export function describeDecisionAuthority(
  authority: unknown,
  context: DecisionAuthorityContext = {},
): string | null {
  const {
    coverageCapApplied = false,
    ruleId = null,
    rulepack = null,
    gate = null,
  } = context;

  const rule = rulepack && ruleId ? `${rulepack}::${ruleId}` : (ruleId || rulepack || null);

  switch (authority) {
    case 'org_block':
      return 'Decided by organization policy (blocklist).';
    case 'org_allow_exception':
      return 'Decided by organization policy (allow exception).';
    case 'baseline_governance':
      return rule
        ? `Decided by Chrome Web Store policy review (governance rule ${rule}).`
        : 'Decided by Chrome Web Store policy review (governance policy rule).';
    case 'hard_gate':
      return `Decided by a hard security/privacy gate${gate ? ` (${gate})` : ''}.`;
    case 'score_threshold':
      return coverageCapApplied
        ? 'Limited by analysis coverage; needs review.'
        : 'Decided by an older version of the scanner. Rescan for a current decision.';
    case 'insufficient_data':
    case 'low_confidence':
      return 'Limited by analysis coverage; needs review.';
    case 'score_pass':
    case 'table_pass':
      return 'No blocking issue in the checks performed.';
    case 'table_violation':
      if (gate) return `Decided by a finding that blocks on its own (${gate}).`;
      return rule
        ? `Decided by a finding that blocks on its own: governance rule ${rule}.`
        : 'Decided by a finding that blocks on its own.';
    case 'table_concern':
      return rule
        ? `Decided by findings that need review, including governance rule ${rule}.`
        : 'Decided by a finding that needs review.';
    case 'table_coverage':
      return 'Limited by analysis coverage; needs review.';
    default:
      return null;
  }
}

export interface DecisionAuthorityDisplay {
  authority: string;
  description: string | null;
  fallbackLabel: string;
  isPolicyDecision: boolean;
}

/**
 * Full "why this verdict" element model: the plain sentence, whether a
 * governance rulepack drove it (so the UI can tag it a POLICY_DECISION distinct
 * from the governance score), and a humanized fallback label for unknown
 * authorities. Returns null when there is no authority to explain.
 */
export function resolveDecisionAuthorityDisplay(
  authority: string | null | undefined,
  context: DecisionAuthorityContext = {},
): DecisionAuthorityDisplay | null {
  if (!authority) return null;
  const description = describeDecisionAuthority(authority, context);
  return {
    authority,
    description,
    fallbackLabel: humanizeAuthorityToken(authority),
    isPolicyDecision:
      authority === 'baseline_governance' ||
      ((authority === 'table_concern' || authority === 'table_violation') &&
        Boolean(context.ruleId || context.rulepack) && !context.gate),
  };
}
