import { decisionText, displayReason, readCoverageStatus, readScanDecision, readScanLimitations } from './scanDecision';
import { claimLabel, readDecisionTable } from './decisionTable';
/**
 * normalizeScanResult - Data Mapping Layer
 *
 * Transforms RawScanResult API payload into ReportViewModel for UI consumption.
 *
 * MAPPING RULES:
 * A) The decision comes from the served verdict (governance_bundle.decision,
 *    final_* fields, or the verdict copies in scoring_v2). No score is read or
 *    shown: the API stops serving it (7.7).
 * B) Evidence index (source order - NO GUESSING):
 *    1. raw.governance_bundle?.signal_pack?.evidence (SignalPack - List<ToolEvidence>)
 *    2. raw.signal_pack?.evidence (if API returns it directly)
 *    3. raw.governance_bundle?.evidence_index?.evidence (legacy - dict keyed by evidence_id)
 *    -> Returns {} if no evidence exists (never throws)
 * C) Key findings: the decision table's violations, coverage limits, the
 *    governance rule's reasons, then up to three of the table's concerns;
 *    served reasons as a fallback
 * D) Bands: each layer from the table's level for that dimension ('NA' when not
 *    assessed); the overall band from the served risk level, floored by the verdict
 * E) Never compute scores client-side - only display what backend sent
 */

import type {
  RawScanResult,
  RawEvidenceItem,
  RawToolEvidence,
  ReportViewModel,
  MetaVM,
  ScoresVM,
  ScoreBand,
  Decision,
  FactorsByLayerVM,
  FactorVM,
  KeyFindingVM,
  KeyFindingEvidence,
  FindingSeverity,
  PermissionsVM,
  EvidenceItemVM,
  ConsumerInsights,
} from './reportTypes';

/**
 * Normalized highlights for UI display
 */
export interface NormalizedHighlights {
  oneLiner: string;
  keyPoints: string[];
  whatToWatch: string[];
}

/**
 * normalizeHighlights - Extracts one-liner, key points, and what-to-watch with proper priority
 *
 * Priority for Key Points:
 * 1. summary.why_this_score or summary.key_findings (non-empty)
 * 2. report_view_model.highlights.key_points if present
 * 3. deterministic fallback from backend highlights
 *
 * Priority for What to watch:
 * 1. report_view_model.highlights.what_to_watch (non-empty)
 * 2. deterministic fallback from backend highlights
 */
export function normalizeHighlights(raw: RawScanResult | null | undefined): NormalizedHighlights {
  const result: NormalizedHighlights = {
    oneLiner: '',
    keyPoints: [],
    whatToWatch: []
  };

  if (!raw || readScanLimitations(raw).scoped) return result;

  const reportViewModel = raw.report_view_model;
  const llmSummary = raw.summary || reportViewModel?.summary;

  // 1. One-liner
  result.oneLiner = llmSummary?.one_liner
    || llmSummary?.summary
    || '';

  // 2. Key Points (why_this_score)
  const llmWhy = llmSummary?.why_this_score || llmSummary?.key_findings;
  const llmKeyPoints = reportViewModel?.highlights?.key_points;

  if (Array.isArray(llmWhy) && llmWhy.length > 0) {
    result.keyPoints = llmWhy.filter(p => p && typeof p === 'string' && p.trim() !== '');
  } else if (Array.isArray(llmKeyPoints) && llmKeyPoints.length > 0) {
    result.keyPoints = llmKeyPoints.filter(p => p && typeof p === 'string' && p.trim() !== '');
  }

  // 3. What to watch
  const llmWatch = reportViewModel?.highlights?.what_to_watch || llmSummary?.what_to_watch || llmSummary?.recommendations;
  if (Array.isArray(llmWatch) && llmWatch.length > 0) {
    result.whatToWatch = llmWatch.filter(p => p && typeof p === 'string' && p.trim() !== '');
  }

  // If oneLiner is empty, use a placeholder based on decision
  if (!result.oneLiner) {
    const decision = readScanDecision(raw)?.verdict;
    if (decision === 'BLOCK') result.oneLiner = 'This extension was blocked by automated security checks.';
    else if (decision === 'NEEDS_REVIEW') result.oneLiner = 'This extension requires manual review before use.';
    else result.oneLiner = 'This extension has been analyzed for security, privacy, and compliance risks.';
  }

  return result;
}

// =============================================================================
// HELPER FUNCTIONS
// =============================================================================

/**
 * Safely get a value or return a default
 */
function safeGet<T>(value: T | undefined | null, defaultValue: T): T {
  return value !== undefined && value !== null ? value : defaultValue;
}

/** Summarize coverage using the recorded limitations and positive SAST evidence. */
export function resolveCoverage(
  raw: RawScanResult | null | undefined
): { level: 'full' | 'partial' | 'limited'; label: string; tone: 'good' | 'warn' } {
  const limitations = readScanLimitations(raw);
  if (limitations.insufficient) {
    return { level: 'limited', label: 'Limited coverage', tone: 'warn' };
  }
  if (limitations.incomplete || limitations.coverageLimited || limitations.reasons.length || !limitations.sastRan) {
    return { level: 'partial', label: 'Partial coverage', tone: 'warn' };
  }
  return { level: 'full', label: 'Code analysis ran', tone: 'good' };
}

/**
 * Explicit per-analyzer status for the coverage/evidence UI. Never infers "clean"
 * from an analyzer that did not run. Reads the persisted signal pack
 * (governance_bundle.signal_pack) which records what each analyzer actually did.
 */
export function resolveAnalyzerStatus(
  raw: RawScanResult | null | undefined
): Array<{ key: string; label: string; status: string; ok: boolean }> {
  const anyRaw = (raw || {}) as {
    governance_bundle?: { signal_pack?: Record<string, unknown> };
    sast_results?: { files_scanned?: number; scan_error?: boolean };
  };
  const sp = (anyRaw.governance_bundle?.signal_pack || {}) as Record<string, any>;
  const out: Array<{ key: string; label: string; status: string; ok: boolean }> = [];

  // SAST
  const sast = sp.sast || {};
  const sastFiles = Number(sast.files_scanned ?? anyRaw.sast_results?.files_scanned ?? 0);
  if (sast.scan_error || anyRaw.sast_results?.scan_error) {
    out.push({ key: 'sast', label: 'Code analysis (SAST)', status: 'failed to run', ok: false });
  } else if (sastFiles > 0) {
    out.push({ key: 'sast', label: 'Code analysis (SAST)', status: `ran on ${sastFiles} file${sastFiles === 1 ? '' : 's'}`, ok: true });
  } else {
    out.push({ key: 'sast', label: 'Code analysis (SAST)', status: 'did not run — code not analyzed', ok: false });
  }

  // Network
  const net = sp.network || {};
  out.push(net.enabled
    ? { key: 'network', label: 'Network / exfiltration', status: 'analyzed', ok: true }
    : { key: 'network', label: 'Network / exfiltration', status: 'did not run', ok: false });

  return out;
}

/**
 * Resolve store-listing provenance/trust. A result should never over-reassure
 * when the listing itself is unverified. Surfaces the honest edge cases:
 *   - foreign:    published on the Edge (non-Chrome) store
 *   - unverified: fabricated/placeholder Chrome URL, or no listing metadata
 *   - verified:   a real Chrome Web Store listing with captured metadata
 * `notes` explains *why*, for progressive disclosure in the UI.
 */
export function resolveProvenance(
  raw: RawScanResult | null | undefined
): {
  level: 'verified' | 'unverified' | 'foreign';
  label: string;
  tone: 'good' | 'warn';
  store: 'chrome' | 'edge' | 'unknown';
  notes: string[];
} {
  const notes: string[] = [];
  if (!raw) {
    return { level: 'unverified', label: 'Unverified listing', tone: 'warn', store: 'unknown', notes: ['No scan data available.'] };
  }

  const anyRaw = raw as unknown as {
    url?: string;
    metadata?: { user_count?: unknown; rating?: unknown; version?: unknown; last_updated?: unknown };
    manifest?: { update_url?: string; version?: string };
  };
  const url = typeof anyRaw.url === 'string' ? anyRaw.url : '';
  const updateUrl = anyRaw.manifest?.update_url || '';
  const meta = anyRaw.metadata || {};

  // Parse the listing URL strictly: a malformed URL, a non-http(s) scheme, or a
  // host that is not an actual store cannot support a "Verified listing" claim.
  let parsedUrl: URL | null = null;
  if (url) {
    try {
      parsedUrl = new URL(url);
      if (parsedUrl.protocol !== 'https:' && parsedUrl.protocol !== 'http:') parsedUrl = null;
    } catch {
      parsedUrl = null;
    }
  }
  const urlHost = parsedUrl?.hostname.toLowerCase() ?? '';
  const urlIsChromeHost =
    urlHost === 'chromewebstore.google.com' ||
    (urlHost === 'chrome.google.com' && (parsedUrl?.pathname.toLowerCase().startsWith('/webstore') ?? false));
  const urlIsEdgeStore = urlHost === 'microsoftedge.microsoft.com';

  // Verification requires a real store DETAIL page (optional slug + 32-char
  // [a-p] extension ID) — homepages, search, and category pages identify no
  // listing. The literal slug "x" is the fabricated placeholder. (Kept in sync
  // with isUnverifiedStoreUrl in signalMapper.js.)
  let detailMatch: RegExpMatchArray | null = null;
  if (parsedUrl) {
    if (urlHost === 'chromewebstore.google.com') {
      detailMatch = parsedUrl.pathname.match(/^\/detail\/(?:([^/]+)\/)?([a-p]{32})\/?$/i);
    } else if (urlHost === 'chrome.google.com') {
      detailMatch = parsedUrl.pathname.match(/^\/webstore\/detail\/(?:([^/]+)\/)?([a-p]{32})\/?$/i);
    }
  }
  const urlIsChromeStoreDetail =
    Boolean(detailMatch) && (detailMatch?.[1] || '').toLowerCase() !== 'x';

  let store: 'chrome' | 'edge' | 'unknown' = 'unknown';
  if (/edge\.microsoft\.com/i.test(updateUrl) || urlIsEdgeStore) store = 'edge';
  else if (/clients2\.google\.com/i.test(updateUrl) || urlIsChromeHost) store = 'chrome';

  // The URL only supports verification when it parses and is an actual Chrome
  // Web Store detail page (placeholder slug excluded by the regex check).
  const placeholderUrl = !parsedUrl || !urlIsChromeStoreDetail;
  const missingMetadata = meta.user_count == null && meta.rating == null && meta.version == null;

  // Version mismatch: the listing metadata does not describe the scanned build,
  // so the listing cannot honestly be presented as verified for this scan.
  const manifestVersion = anyRaw.manifest?.version;
  const metaVersion = meta.version;
  const versionMismatch = Boolean(
    manifestVersion && metaVersion && String(manifestVersion) !== String(metaVersion)
  );
  if (versionMismatch) {
    notes.push(`Scanned build (v${manifestVersion}) differs from the listed version (v${metaVersion}).`);
  }

  // Staleness: an extension not updated in over a year is worth flagging in the
  // disclosure notes (it already feeds the Maintenance score factor; this only
  // surfaces it — it does not change the listing-trust level).
  const lastUpdated = (meta as { last_updated?: unknown }).last_updated;
  if (typeof lastUpdated === 'string' && lastUpdated.trim()) {
    const parsed = new Date(lastUpdated);
    if (!Number.isNaN(parsed.getTime()) && Date.now() - parsed.getTime() > 365 * 24 * 60 * 60 * 1000) {
      notes.push(`Not updated since ${lastUpdated} — may be unmaintained.`);
    }
  }

  if (store === 'edge') {
    notes.push('Published on the Microsoft Edge Add-ons store, not the Chrome Web Store.');
    return { level: 'foreign', label: 'Edge listing', tone: 'warn', store, notes };
  }
  if (placeholderUrl) notes.push('Store listing could not be verified (missing, malformed, or non-store URL).');
  if (missingMetadata) notes.push('No store listing metadata (installs, rating, version) was captured.');

  if (placeholderUrl || missingMetadata || versionMismatch) {
    return { level: 'unverified', label: 'Unverified listing', tone: 'warn', store, notes };
  }
  return { level: 'verified', label: 'Verified listing', tone: 'good', store, notes };
}

/**
 * Map decision string to normalized Decision type
 */
function normalizeDecision(decision?: string | null): Decision {
  if (!decision) return null;
  const upper = decision.toUpperCase();
  if (upper === 'ALLOW') return 'ALLOW';
  if (upper === 'BLOCK') return 'BLOCK';
  if (upper === 'WARN' || upper === 'NEEDS_REVIEW') return 'WARN';
  return null;
}

/**
 * Get score band from risk_level string (from backend scoring_v2)
 * Maps: "low" -> GOOD, "medium" -> WARN, "high"/"critical" -> BAD
 */
function bandFromRiskLevel(riskLevel: string | null | undefined): ScoreBand | null {
  if (!riskLevel) return null;
  const lower = riskLevel.toLowerCase();
  if (lower === 'low' || lower === 'none') return 'GOOD';
  if (lower === 'medium') return 'WARN';
  if (lower === 'high' || lower === 'critical') return 'BAD';
  return null;
}

/**
 * Floor a displayed/serialized risk level so it can never contradict the
 * authoritative verdict. A BLOCK must not read as "low"/"none"; a NEEDS_REVIEW
 * (WARN) must not imply fully safe. ALLOW / unrated pass through unchanged.
 *
 * Display/serialization coherence only — it does NOT change any numeric score,
 * weight, or the stored risk_level; it only prevents the displayed band from
 * telling a different story than the verdict.
 */
export function coherentRiskLevel(
  decision: string | null | undefined,
  riskLevel: string | null | undefined
): string | null | undefined {
  const verdict = (decision || '').toUpperCase();
  const level = (riskLevel || '').toLowerCase();
  const readsSafe = level === 'low' || level === 'none' || level === '';
  if (verdict === 'BLOCK') return readsSafe ? 'high' : riskLevel;
  if (verdict === 'WARN' || verdict === 'NEEDS_REVIEW') return readsSafe ? 'medium' : riskLevel;
  return riskLevel;
}

const SAST_HUMAN_TITLE: Record<string, string> = {
  'extension-detects-incognito': 'Detects private browsing mode',
  'eval-usage': 'Runs dynamically created code',
  'dynamic-script-injection': 'Injects scripts into web pages',
  'remote-code-execution': 'Loads and runs code from the internet',
  'crypto-mining': 'May use your computer for crypto mining',
  'keylogger-pattern': 'May record your keystrokes',
  'data-exfiltration': 'Sends data to external servers',
  'obfuscated-code': 'Contains hidden or hard-to-read code',
  'cookie-access': 'Reads your browser cookies',
  'history-access': 'Reads your browsing history',
  'clipboard-access': 'Reads your clipboard',
  'screenshot-capture': 'Can take screenshots',
  'webcam-access': 'Can access your camera',
  'microphone-access': 'Can access your microphone',
  'password-access': 'May access saved passwords',
  'form-data-access': 'Reads data you type into forms',
};

// Friendly labels for the custom Semgrep rule behaviors (keyed on the specific
// last segment of the dotted rule id, e.g. `...credential.theft.chrome_identity_api`).
// Titles describe the behavior plainly — never the scary rule taxonomy.
const SAST_BEHAVIOR_TITLE: Record<string, string> = {
  chrome_identity_api: 'Uses Chrome sign-in (identity)',
  fetch_credentials_include: 'Sends authenticated network requests',
  chrome_runtime_external: 'Messages other extensions',
  external_api_calls: 'Calls external APIs',
  document_cookie_access: 'Reads cookies',
  chrome_cookies_api: 'Reads cookies',
  storage_access: 'Uses local storage',
  indexeddb_storage: 'Uses local storage',
  websocket_connection: 'Opens a websocket connection',
  keylogger: 'Listens to keyboard input',
  password_extraction: 'Reads password fields',
  password_input_hooks: 'Hooks password inputs',
  form_serialization: 'Reads form field values',
  submit_intercept: 'Intercepts form submissions',
  dynamic_script_loading: 'Loads and runs remote code',
  server_list: 'Contains hardcoded server list',
  periodic_beacon: 'Beacons to external servers',
  image_steganography: 'May hide data in images',
  base64_encoded_data: 'Encoded data pattern detected',
  dns_tunneling: 'May tunnel data over DNS',
  url_and_userid: 'Sends user id to a URL',
  override_fetch_xhr: 'Intercepts network requests',
  cookie_exfiltration: 'Sends cookies externally',
  clipboard_hijack: 'Reads and replaces clipboard',
  silent_payment: 'May trigger silent payments',
  random_domain_pattern: 'Contacts unusual-looking domains',
};

function humanizeSastCheckId(checkId: string): string {
  if (!checkId || typeof checkId !== 'string') return 'Code finding';
  if (SAST_HUMAN_TITLE[checkId]) return SAST_HUMAN_TITLE[checkId];
  // Custom rules are dotted paths (src.extension_shield.config.<cat>.<sub>.<behavior>).
  // Humanize the specific behavior (last segment), not the whole path.
  const suffix = checkId.split('.').pop() || checkId;
  if (SAST_BEHAVIOR_TITLE[suffix]) return SAST_BEHAVIOR_TITLE[suffix];
  return suffix.replace(/[-_]/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
}

function stringList(value: unknown): string[] {
  if (!value) return [];
  if (Array.isArray(value)) {
    return value
      .flatMap((v) => stringList(v))
      .filter(Boolean);
  }
  if (typeof value === 'string') {
    return value
      .split(',')
      .map((v) => v.trim())
      .filter(Boolean);
  }
  return [];
}

function humanizeRiskToken(token: unknown): string {
  const raw = String(token || '').trim();
  if (!raw) return '';
  return raw
    .replace(/^prohibited_perm:/, '')
    .replace(/^policy:/, '')
    .replace(/broad_host_access/g, 'broad host access')
    .replace(/travel_docs_tos_automation_risk/g, 'travel-docs automation policy risk')
    .replace(/travel_docs_third_party_processor_risk/g, 'travel-docs third-party processor policy risk')
    .replace(/\+/g, ' + ')
    .replace(/_/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function readableList(values: unknown[], limit = 5): string {
  const clean = values.map(humanizeRiskToken).filter(Boolean);
  const unique = Array.from(new Set(clean));
  const shown = unique.slice(0, limit);
  const extra = unique.length > limit ? ` +${unique.length - limit} more` : '';
  return `${shown.join(', ')}${extra}`;
}

/**
 * Extract all findings by layer from raw scan results
 * Includes SAST findings, factors, gates, and other analysis results
 */
export function extractFindingsByLayer(raw: RawScanResult | null | undefined): {
  security: KeyFindingVM[];
  privacy: KeyFindingVM[];
  governance: KeyFindingVM[];
} {
  const result = {
    security: [] as KeyFindingVM[],
    privacy: [] as KeyFindingVM[],
    governance: [] as KeyFindingVM[],
  };

  if (!raw) return result;

  const sastResults = raw.sast_results;
  const permsAnalysis = raw.permissions_analysis;
  // Evidence lookup for the SAST findings below.
  const fileIndex = buildSignalPackFileIndex(raw);

  // 1. Extract SAST findings for Security layer (prioritize high severity)
  if (sastResults) {
    const sastFindings = sastResults.sast_findings || sastResults.sastFindings || {};
    const sastFindingsList: Array<{ severity: FindingSeverity; title: string; summary: string; checkId?: string; filePath: string; lineNum?: number; snippet?: string }> = [];

    if (typeof sastFindings === 'object' && !Array.isArray(sastFindings)) {
      Object.entries(sastFindings).forEach(([filePath, findings]) => {
        if (Array.isArray(findings)) {
          findings.forEach((finding: any) => {
            const extra = finding.extra || {};
            const severity = (extra.severity || 'INFO').toUpperCase();
            const message = extra.message || finding.check_id || 'SAST finding';
            const checkId = finding.check_id || 'unknown';
            const lineNum = finding.start?.line;
            const snippet = typeof extra.lines === 'string' ? extra.lines : undefined;

            // Map severity to finding level
            let findingSeverity: FindingSeverity = 'low';
            if (severity === 'CRITICAL' || severity === 'ERROR') {
              findingSeverity = 'high';
            } else if (severity === 'HIGH' || severity === 'WARNING') {
              findingSeverity = 'medium';
            }

            sastFindingsList.push({
              severity: findingSeverity,
              title: humanizeSastCheckId(checkId),
              summary: message,
              checkId: String(checkId),
              filePath: finding.path || filePath,
              lineNum: typeof lineNum === 'number' ? lineNum : undefined,
              snippet,
            });
          });
        }
      });
    }

    // Sort by severity (high > medium > low) and take top 10
    sastFindingsList.sort((a, b) => {
      const order = { high: 3, medium: 2, low: 1 };
      return (order[b.severity] || 0) - (order[a.severity] || 0);
    });

    sastFindingsList.slice(0, 10).forEach(f => {
      // Prefer the canonical signal_pack.evidence line for this file, else the
      // finding's own start line. Evidence is display-only (not drawer-openable).
      const spHit = f.filePath ? fileIndex[`sast::${f.filePath}`] : undefined;
      const filePath = f.filePath || spHit?.filePath;
      const lineStart = f.lineNum ?? spHit?.lineStart ?? null;
      const evidence: KeyFindingEvidence = filePath
        ? {
            kind: 'sast', available: true, filePath: toRelativeEvidencePath(filePath),
            lineStart, lineEnd: spHit?.lineEnd ?? null,
            snippet: f.snippet ?? spHit?.snippet, sourceViewerPath: filePath,
            label: codeEvidenceLabel(filePath, lineStart), evidenceIds: [],
          }
        : { kind: 'sast', available: false };
      // Pattern-only exfil/encoded detections have no destination evidence here —
      // clarify so the finding is not read as confirmed exfiltration.
      const suffix = String(f.checkId || '').toLowerCase().split('.').pop() || '';
      const PATTERN_ONLY_EXFIL = new Set([
        'base64_encoded_data', 'periodic_beacon', 'image_steganography',
        'dns_tunneling', 'override_fetch_xhr', 'url_and_userid',
      ]);
      let summary = f.summary.length > 100 ? `${f.summary.substring(0, 97)}...` : f.summary;
      if (PATTERN_ONLY_EXFIL.has(suffix)) {
        summary = `${summary} — no confirmed external destination shown.`;
      }
      result.security.push({
        title: f.title,
        severity: f.severity,
        layer: 'security',
        summary,
        evidenceIds: [],
        evidence,
      });
    });
  }

  // 2. The decision table's findings at concern level or above, by dimension.
  // They replace the score engine's factors and gates (7.7).
  tableKeyFindings(raw).forEach((finding) => result[finding.layer].push(finding));

  // Files the entropy check found obfuscated, a served fact of their own.
  const entropy = (raw.governance_bundle?.signal_pack as { entropy?: { suspected_obfuscation_files?: unknown } } | undefined)?.entropy;
  const obfuscated = Array.isArray(entropy?.suspected_obfuscation_files)
    ? entropy.suspected_obfuscation_files.filter((file): file is string => typeof file === 'string' && file.trim() !== '')
    : [];
  if (obfuscated.length) {
    result.security.push({
      title: 'Hidden Code',
      severity: 'medium',
      layer: 'security',
      summary: `${obfuscated.length} ${obfuscated.length === 1 ? 'file looks' : 'files look'} obfuscated: ${obfuscated.slice(0, 3).join(', ')}`,
      evidenceIds: [],
      evidence: { kind: 'summary', available: false },
    });
  }

  // 3. Extract privacy-specific findings (permissions, exfil)
  if (permsAnalysis) {
    const PERM_HUMAN: Record<string, string> = {
      cookies: 'read your cookies',
      webRequest: 'see your web traffic',
      webRequestBlocking: 'intercept and modify your web traffic',
      tabs: 'access all your browser tabs',
      history: 'read your browsing history',
      bookmarks: 'read your bookmarks',
      clipboardRead: 'read your clipboard',
      downloads: 'access your downloads',
      management: 'manage other extensions',
      nativeMessaging: 'communicate with desktop apps',
      debugger: 'debug pages and extensions',
      proxy: 'modify proxy settings',
      geolocation: 'access your location',
    };
    const permsDetails = permsAnalysis.permissions_details || {};
    Object.entries(permsDetails).forEach(([permName, details]: [string, any]) => {
      if (details && details.is_reasonable === false) {
        const humanPerm = PERM_HUMAN[permName] || `use "${permName}"`;
        result.privacy.push({
          title: `Unnecessary permission to ${humanPerm}`,
          severity: 'medium',
          layer: 'privacy',
          summary: details.reason || `This extension may not need the ability to ${humanPerm}.`,
          evidenceIds: [],
        });
      }
    });
  }

  // 4. Extract governance findings (policy, disclosure)
  const privacyCompliance = raw.privacy_compliance || raw.report_view_model?.raw?.privacy_compliance;
  if (privacyCompliance) {
    const governanceChecks = privacyCompliance.governance_checks || [];
    governanceChecks.forEach((check: any) => {
      if (typeof check === 'object' && check.status && check.status !== 'PASS') {
        result.governance.push({
          title: check.check || 'Governance check',
          severity: check.status === 'FAIL' ? 'high' : 'medium',
          layer: 'governance',
          summary: check.note || check.reason || '',
          evidenceIds: [],
        });
      }
    });
  }

  return result;
}

/**
 * Map gate decision to band severity
 * BLOCK -> BAD, WARN/NEEDS_REVIEW -> WARN, ALLOW -> null (no override)
 */
function gateDecisionToBand(decision: string | null | undefined): ScoreBand | null {
  if (!decision) return null;
  const upper = (decision || '').toUpperCase();
  if (upper === 'BLOCK') return 'BAD';
  if (upper === 'WARN' || upper === 'NEEDS_REVIEW') return 'WARN';
  return null;
}

/**
 * Compute effective band by combining score-based band with gate-based band
 * Uses ordering: GOOD < WARN < BAD
 * Returns the more severe of the two bands
 */
function computeEffectiveBand(scoreBand: ScoreBand, gateBand: ScoreBand | null): ScoreBand {
  if (!gateBand || gateBand === 'NA') return scoreBand;
  if (scoreBand === 'NA') return gateBand;

  // Order: GOOD < WARN < BAD
  const severity: Record<ScoreBand, number> = {
    'GOOD': 1,
    'WARN': 2,
    'BAD': 3,
    'NA': 0,
  };

  return severity[gateBand] > severity[scoreBand] ? gateBand : scoreBand;
}

/**
 * Assert that a value exists and return it, or throw
 */
function assertExists<T>(value: T | undefined | null, name: string): T {
  if (value === undefined || value === null) {
    // console.warn(`[normalizeScanResult] Missing expected field: ${name}`); // prod: no console
    throw new Error(`Missing required field: ${name}`);
  }
  return value;
}

// =============================================================================
// EXTRACTION HELPERS
// =============================================================================

/**
 * Select the real top contributing factors for a layer tile.
 *
 * Factors are stored in a fixed order, so slicing the
 * first N surfaces default labels even when they scored
 * zero and did not contribute. This keeps only factors that actually added risk
 * (severity or contribution > 0), ranked by contribution. Returns [] when the
 * layer is clean — the tile then shows just its score, no misleading chips.
 */
export function topContributingFactors(
  factors: FactorVM[] | null | undefined,
  limit = 2
): FactorVM[] {
  if (!Array.isArray(factors)) return [];
  return factors
    .filter((f) => f && f.name && (((f.severity ?? 0) > 0) || ((f.riskContribution ?? 0) > 0)))
    .sort((a, b) => (b.riskContribution ?? b.severity ?? 0) - (a.riskContribution ?? a.severity ?? 0))
    .slice(0, Math.max(0, limit));
}

// =============================================================================
// EVIDENCE EXTRACTION - Stable, never throws
// =============================================================================

/**
 * Convert a single evidence item to EvidenceItemVM (safe, never throws)
 */
function toEvidenceItemVM(
  ev: RawToolEvidence | RawEvidenceItem | null | undefined,
  id?: string
): EvidenceItemVM | null {
  if (!ev || typeof ev !== 'object') return null;

  try {
    // Handle both ToolEvidence (array format) and EvidenceItem (dict format)
    const toolEvidence = ev as RawToolEvidence;
    const evidenceItem = ev as RawEvidenceItem;

    return {
      toolName: toolEvidence.tool_name || evidenceItem.provenance?.split(':')[0] || undefined,
      filePath: ev.file_path ?? undefined,
      lineStart: ev.line_start,
      lineEnd: ev.line_end,
      snippet: ev.snippet ?? undefined,
      timestamp: toolEvidence.timestamp || evidenceItem.created_at,
      rawData: ev,
    };
  } catch {
    // console.warn(`[buildEvidenceIndex] Failed to convert evidence item: ${id || 'unknown'}`); // prod: no console
    return null;
  }
}

/**
 * Extract evidence items from raw scan result
 *
 * SOURCE ORDER (no guessing):
 * 1. raw.governance_bundle?.signal_pack?.evidence (SignalPack - List<ToolEvidence>)
 * 2. raw.signal_pack?.evidence (if API returns it directly at top level)
 * 3. raw.governance_bundle?.evidence_index?.evidence (legacy - dict keyed by evidence_id)
 *
 * @returns Array of evidence items with their IDs, or empty array if no evidence
 */
export function extractEvidenceItems(
  raw: RawScanResult | null | undefined
): Array<{ id: string; evidence: EvidenceItemVM }> {
  const result: Array<{ id: string; evidence: EvidenceItemVM }> = [];

  if (!raw) return result;

  try {
    // Source 1: governance_bundle.signal_pack.evidence (LIST - primary source)
    const signalPackEvidence = raw.governance_bundle?.signal_pack?.evidence;
    if (Array.isArray(signalPackEvidence) && signalPackEvidence.length > 0) {
      signalPackEvidence.forEach((ev: RawToolEvidence) => {
        const id = ev.evidence_id;
        if (id) {
          const vm = toEvidenceItemVM(ev, id);
          if (vm) result.push({ id, evidence: vm });
        }
      });
      // If we found evidence in SignalPack, use it as primary source
      if (result.length > 0) return result;
    }

    // Source 2: top-level signal_pack.evidence (if API returns it directly)
    const topLevelSignalPack = raw.signal_pack?.evidence;
    if (Array.isArray(topLevelSignalPack) && topLevelSignalPack.length > 0) {
      topLevelSignalPack.forEach((ev: RawToolEvidence) => {
        const id = ev.evidence_id;
        if (id) {
          const vm = toEvidenceItemVM(ev, id);
          if (vm) result.push({ id, evidence: vm });
        }
      });
      // If we found evidence here, return it
      if (result.length > 0) return result;
    }

    // Source 3: governance_bundle.evidence_index.evidence (DICT - legacy fallback)
    const evidenceIndexEvidence = raw.governance_bundle?.evidence_index?.evidence;
    if (evidenceIndexEvidence && typeof evidenceIndexEvidence === 'object' && !Array.isArray(evidenceIndexEvidence)) {
      Object.entries(evidenceIndexEvidence).forEach(([id, ev]: [string, RawEvidenceItem]) => {
        const vm = toEvidenceItemVM(ev, id);
        if (vm) result.push({ id, evidence: vm });
      });
    }
  } catch (error) {
    // console.warn('[extractEvidenceItems] Error extracting evidence:', error); // prod: no console
    // Return whatever we have so far (empty is fine)
  }

  return result;
}

/**
 * Build evidence index from raw scan result
 *
 * Always returns a stable object (defaults to {})
 * Uses extractEvidenceItems for proper source order
 */
function buildEvidenceIndex(raw: RawScanResult): Record<string, EvidenceItemVM> {
  const evidenceIndex: Record<string, EvidenceItemVM> = {};

  try {
    const items = extractEvidenceItems(raw);
    items.forEach(({ id, evidence }) => {
      evidenceIndex[id] = evidence;
    });
  } catch (error) {
    // console.warn('[buildEvidenceIndex] Error building evidence index:', error); // prod: no console
    // Return empty object - never throw
  }

  return evidenceIndex;
}

/**
 * Build "limited coverage" key findings from the coverage-cap / insufficient-data
 * state. When an analyzer could not clear the extension (SAST failed, no
 * analyzable code was scanned, or network analysis was unavailable), THAT —
 * not an ordinary factor like publisher update age — is the real reason the
 * extension needs review. These are surfaced ahead of factor findings so the
 * headline reason matches the score driver. They are coverage limitations, not
 * confirmed threats (each summary says so explicitly).
 */
// =============================================================================
// KEY FINDING EVIDENCE — additive, verifiable references (never fabricated)
// =============================================================================

/** Parse a "[CWS_LIMITED_USE::R5]" rulepack::rule token from a governance rationale. */
function parseRulepackRule(rationale: unknown): { rulepack?: string; ruleId?: string } {
  if (typeof rationale !== 'string') return {};
  const m = rationale.match(/\[([A-Za-z0-9_]+)::([A-Za-z0-9_]+)\]/);
  return m ? { rulepack: m[1], ruleId: m[2] } : {};
}

/**
 * Normalize a code-evidence path for DISPLAY: strip any local/machine prefix so
 * only the extension/archive-relative path is shown (e.g.
 * "/Users/…/extensions_storage/extracted_xxx/js/background.js" -> "js/background.js").
 * Never returns a string containing "/Users/", "/home/", a drive root,
 * "extensions_storage" or "extracted_". The raw path is preserved separately
 * (evidence.sourceViewerPath) for internal use.
 */
export function toRelativeEvidencePath(path: unknown): string {
  if (typeof path !== 'string' || !path) return '';
  const s = path.replace(/\\/g, '/');
  // Prefer the archive-relative tail after the extraction dir.
  const extracted = s.match(/(?:^|\/)extracted_[^/]*\/(.+)$/);
  if (extracted) return extracted[1];
  const storage = s.match(/(?:^|\/)extensions_storage\/(.+)$/);
  if (storage) return storage[1];
  // Any remaining absolute/local path -> keep only the basename to avoid leaks.
  if (s.startsWith('/') || /^[a-zA-Z]:\//.test(s) || /\/(?:Users|home)\//i.test(s)) {
    return s.split('/').filter(Boolean).pop() || '';
  }
  return s;
}

function codeEvidenceLabel(filePath?: string, lineStart?: number | null): string | undefined {
  if (!filePath) return undefined;
  const rel = toRelativeEvidencePath(filePath);
  return typeof lineStart === 'number' && lineStart > 0 ? `${rel}:${lineStart}` : rel;
}

/**
 * Parse a synthetic factor evidence id into (tool, file, token). Factor ids
 * encode the signal, not a content hash, e.g.:
 *   "entropy:file:js/jsonpath.js"                         -> tool=entropy, file=js/jsonpath.js
 *   "sast:src...base64_encoded_data:service_worker.js"    -> tool=sast,    file=service_worker.js
 *   "perm:high_risk:cookies" / "manifest:issue:missing_csp" / "combo:broad_host_access"
 * The file is the last ":"-segment (extension file paths use "/", not ":");
 * the token is that same last segment, used for permission/manifest references.
 */
function parseSyntheticEvidenceId(id: unknown): { tool: string; file: string; token: string } {
  if (typeof id !== 'string' || !id.includes(':')) return { tool: '', file: '', token: '' };
  const parts = id.split(':');
  const last = parts[parts.length - 1];
  return { tool: parts[0].toLowerCase(), file: last, token: last };
}

/**
 * Index signal_pack.evidence by `${tool_name}::${file_path}` so a factor's
 * synthetic id (which shares the tool + file, not the content hash) can be
 * resolved to the real file/line/snippet the payload already carries.
 */
function buildSignalPackFileIndex(raw: RawScanResult): Record<string, EvidenceItemVM> {
  const idx: Record<string, EvidenceItemVM> = {};
  try {
    extractEvidenceItems(raw).forEach(({ evidence }) => {
      if (evidence && evidence.toolName && evidence.filePath) {
        idx[`${String(evidence.toolName).toLowerCase()}::${evidence.filePath}`] = evidence;
      }
    });
  } catch { /* never throw — evidence is best-effort */ }
  return idx;
}

/** Resolve the first file-backed (sast/entropy) synthetic id to its signal-pack evidence. */
function resolveSyntheticCodeEvidence(
  ids: string[],
  fileIndex: Record<string, EvidenceItemVM>,
): EvidenceItemVM | null {
  for (const id of ids) {
    const { tool, file } = parseSyntheticEvidenceId(id);
    if ((tool === 'sast' || tool === 'entropy') && file) {
      const hit = fileIndex[`${tool}::${file}`];
      if (hit && hit.filePath) return hit;
    }
  }
  return null;
}

/**
 * Titles for the decision table's claims (ADR 0006), in plain words. A claim
 * without one is shown by its name. Rulepack claims are not listed here: their
 * rule's own reason is served in `final_reasons`.
 */
const CLAIM_TITLE: Record<string, string> = {
  network_send: 'Sends data to external servers',
  network_code_pattern: 'Code that can send network requests',
  network_permission: 'Permission to send network requests',
  undisclosed_data_exposure: 'Data access not disclosed in the listing',
  sensitive_common_capability: 'Uses sensitive browser capabilities',
  sensitive_permission: 'Requests a sensitive permission',
  restricted_permission: 'Requests a restricted permission',
  key_capture: 'Captures key presses',
  secret_read: 'Reads credentials or secrets',
  secret_sent_out: 'Sends credentials or secrets out',
  malicious_behavior_pattern: 'Code pattern matching known malicious behavior',
  malicious_behavior_confirmed: 'Known malicious behavior',
  'unclassified_code_finding.error': 'Code analysis finding',
  'unclassified_code_finding.warning': 'Code analysis note',
  no_privacy_policy: 'No privacy policy',
};

/** The reason the API gives a saved report whose analysis cannot be re-checked. */
const UNVERIFIED_REPORT_REASON = 'Saved independent analysis could not be verified';

const TABLE_SEVERITY: Record<string, FindingSeverity> = { violation: 'high', concern: 'medium' };

/**
 * The decision table's findings at concern level or above, as key findings, most
 * severe first and deciding findings before the rest. These replace the score
 * engine's gates and factors, which are no longer served (7.7).
 */
export function tableKeyFindings(raw: RawScanResult | null | undefined): KeyFindingVM[] {
  const table = readDecisionTable(raw);
  if (!table) return [];
  const deciding = new Set(table.assessments.flatMap((a: { deciding: string[] }) => a.deciding));
  return table.findings
    .filter((f: { claim: string; level: string }) => TABLE_SEVERITY[f.level] && !f.claim.startsWith('rulepack.'))
    .map((f: { id: string; claim: string; level: string; dimension: string | null; examples: string[] }, index: number) => {
      const title = CLAIM_TITLE[f.claim] ?? claimLabel(f.claim);
      const where = /^(.+):(\d+)$/.exec(f.examples[0] ?? '');
      const evidence: KeyFindingEvidence = where
        ? {
            kind: 'sast', available: true, filePath: toRelativeEvidencePath(where[1]),
            lineStart: Number(where[2]), lineEnd: null, sourceViewerPath: where[1],
            label: codeEvidenceLabel(where[1], Number(where[2])), evidenceIds: [],
          }
        : { kind: 'summary', available: false };
      const finding: KeyFindingVM = {
        title,
        severity: TABLE_SEVERITY[f.level],
        layer: (f.dimension ?? 'security') as 'security' | 'privacy' | 'governance',
        summary: f.examples.length ? `${title}: ${f.examples.slice(0, 3).join(', ')}` : title,
        evidenceIds: [],
        evidence,
      };
      return { finding, rank: (f.level === 'violation' ? 0 : 2) + (deciding.has(f.id) ? 0 : 1), index };
    })
    .sort((a: { rank: number; index: number }, b: { rank: number; index: number }) => a.rank - b.rank || a.index - b.index)
    .map(({ finding }: { finding: KeyFindingVM }) => finding);
}

/**
 * The title of the violation that decided a table block, or null. Only a
 * deciding finding counts; a rule's own reason names a rulepack decision.
 */
export function tableDecidingViolation(raw: RawScanResult | null | undefined): string | null {
  const table = readDecisionTable(raw);
  if (!table) return null;
  const deciding = new Set(table.assessments.flatMap((a: { deciding: string[] }) => a.deciding));
  const finding = table.findings.find((f: { id: string; claim: string; level: string }) =>
    f.level === 'violation' && deciding.has(f.id) && !f.claim.startsWith('rulepack.'));
  return finding ? CLAIM_TITLE[finding.claim] ?? claimLabel(finding.claim) : null;
}

function buildCoverageKeyFindings(raw: RawScanResult): KeyFindingVM[] {
  const anyRaw = (raw || {}) as {
    governance_bundle?: { signal_pack?: Record<string, any> };
    sast_results?: { scan_error?: boolean; files_scanned?: number; filesScanned?: number; sast_findings?: Record<string, unknown>; sastFindings?: Record<string, unknown> };
  };

  // Coverage is limited when the table recorded partial or no coverage, when a
  // coverage reason is served, or when the data was insufficient. A report
  // without a table record still shows its coverage finding. That a saved
  // report's analysis could not be verified is its rescan state, shown with
  // its reasons, not a coverage gap of its own.
  const limitations = readScanLimitations(raw);
  const gaps = limitations.reasons.filter((reason) => !reason.startsWith(UNVERIFIED_REPORT_REASON));
  if (!limitations.coverageLimited && !limitations.insufficient && !gaps.length) return [];

  const findings: KeyFindingVM[] = [];
  const mk = (title: string, summary: string, evidence: KeyFindingEvidence): KeyFindingVM => ({
    title, severity: 'medium', layer: 'security', summary, evidenceIds: [], evidence,
  });

  const sp = (anyRaw.governance_bundle?.signal_pack || {}) as Record<string, any>;
  const sast = (sp.sast || anyRaw.sast_results || {}) as {
    scan_error?: boolean; files_scanned?: number; filesScanned?: number;
    sast_findings?: Record<string, unknown>; sastFindings?: Record<string, unknown>;
    coverage_state?: string | null; coverage_version?: number | null; code_files?: number | null; unanalyzed_files?: number;
  };
  const sastFiles = Number(sast.files_scanned ?? sast.filesScanned ?? 0);
  const sastFindings = sast.sast_findings || sast.sastFindings;
  const sastFindingsCount = sastFindings && typeof sastFindings === 'object' ? Object.keys(sastFindings).length : 0;
  const sastRan = sastFiles > 0 || sastFindingsCount > 0;

  if (sast.scan_error) {
    findings.push(mk('Limited code coverage',
      'The code analyzer (SAST) did not complete, so the extension’s code could not be checked. This is why it needs review — not a confirmed threat.',
      { kind: 'coverage', available: true, analyzer: 'SAST', reason: 'Code analysis (SAST) failed to complete', coverageState: 'failed', label: 'Coverage: SAST failed' }));
  } else if (!sastRan) {
    findings.push(mk('No analyzable code scanned',
      'No analyzable code was scanned (often minified or bundled code). The code was not statically analyzed, so it cannot be cleared as safe.',
      { kind: 'coverage', available: true, analyzer: 'SAST', reason: 'No analyzable code was scanned', coverageState: 'no_code_scanned', label: 'Coverage: no code scanned' }));
  }

  const coverageStatus = readCoverageStatus(raw, sast);
  if (!sast.scan_error && coverageStatus === 'partial') {
    const total = Number(sast.code_files) || 0;
    const missed = Number(sast.unanalyzed_files) || 0;
    findings.push(mk('Partial code coverage',
      `${missed} of ${total} code units were not analyzed, so the code cannot be cleared. This is why it needs review — not a confirmed threat.`,
      { kind: 'coverage', available: true, analyzer: 'SAST', reason: 'Code analysis (SAST) did not cover every code unit', coverageState: 'partial', label: 'Coverage: SAST partial' }));
  } else if (!sast.scan_error && coverageStatus === 'outdated') {
    findings.push(mk('Rescan needed',
      'Code coverage was recorded by an older code inventory, so the code cannot be cleared until the extension is rescanned. This is not a confirmed threat.',
      { kind: 'coverage', available: true, analyzer: 'SAST', reason: 'Code coverage was recorded by an older code inventory', coverageState: 'outdated', label: 'Coverage: rescan needed' }));
  }

  if (sp.network?.enabled !== true) {
    findings.push(mk('Network behavior not assessed',
      'This scan does not analyze network behavior.',
      { kind: 'coverage', available: true, analyzer: 'Network / exfiltration', reason: 'Network behavior was not assessed', coverageState: 'not_run', label: 'Coverage: network behavior not assessed' }));
  }

  if (findings.length === 0) {
    const reasonText = gaps[0]
      ?? 'Some analyzers did not run at scan time, so this extension could not be fully cleared.';
    findings.push(mk('Limited analysis coverage', reasonText,
      { kind: 'coverage', available: true, analyzer: 'multiple', reason: reasonText, coverageState: 'limited', label: 'Coverage limited' }));
  }
  return findings;
}

/**
 * Promote the governance Decision Authority's review/block reasons into Key
 * Findings when a governance RULE (rulepack) — not a hard gate — drives the
 * final verdict. Without this, a NEEDS_REVIEW/BLOCK caused by e.g. "Verify
 * clipboard access is limited to user-initiated copy/paste" is invisible in Key
 * Findings, leaving only an advisory factor (like publisher update age) showing.
 *
 * A triggered hard gate already produces its own prominent Key Finding, so this
 * only fires when no gate did — the exact case where the real reason is hidden.
 */
function buildGovernanceReasonKeyFindings(raw: RawScanResult): KeyFindingVM[] {
  // A violation already has its own prominent key finding.
  if (tableKeyFindings(raw).some((finding) => finding.severity === 'high')) return [];

  const decision = readScanDecision(raw);
  if (!decision || (decision.verdict !== 'NEEDS_REVIEW' && decision.verdict !== 'BLOCK')) return [];

  const coverageReasons = readScanLimitations(raw).reasons;
  const reasons = decision.reasons.filter((reason) => !coverageReasons.includes(reason));
  const severity: FindingSeverity = decision.verdict === 'BLOCK' ? 'high' : 'medium';
  const { rulepack, ruleId } = parseRulepackRule(decision.source.rationale);
  const actionRequired = decisionText(decision.source.action_required) ?? undefined;
  const label = rulepack && ruleId ? `Rule ${rulepack}::${ruleId}` : 'Governance rule';
  return reasons.slice(0, 3).map((reason) => ({
    title: reason,
    severity,
    layer: 'governance' as const,
    summary: reason,
    evidenceIds: [],
    evidence: {
      kind: 'governance' as const,
      available: true,
      rulepack, ruleId, finalReason: reason, actionRequired, label,
    },
  }));
}

/**
 * Build key findings from scoring_v2 data
 */
function buildKeyFindings(raw: RawScanResult): KeyFindingVM[] {
  const findings: KeyFindingVM[] = [];
  const table = tableKeyFindings(raw);

  // 1. Violations the decision table recorded, as high severity findings.
  table.filter((f) => f.severity === 'high').forEach((f) => findings.push(f));

  // 1b. Coverage limits and the rescan state, ahead of ordinary findings, so the
  // primary Key Finding explains why the extension needs review.
  buildCoverageKeyFindings(raw).forEach((f) => findings.push(f));

  // 1c. The governance rule's review or block reasons when a rule drives the
  // verdict.
  buildGovernanceReasonKeyFindings(raw).forEach((f) => findings.push(f));

  // 2. Up to three of the table's concerns, deciding ones first.
  table.filter((f) => f.severity !== 'high').slice(0, 3).forEach((f) => findings.push(f));

  if (findings.length === 0) {
    const reasons: string[] = readScanDecision(raw)?.reasons ?? [];
    reasons.forEach((reason: string) => {
      findings.push({
        title: reason,
        severity: 'low',
        layer: 'governance',
        summary: reason,
        evidenceIds: [],
        evidence: { kind: 'summary', available: false },
      });
    });
  }

  // 4. If still no findings, add from legacy summary.key_findings
  if (findings.length === 0 && raw.summary?.key_findings) {
    raw.summary.key_findings.forEach((finding: string) => {
      findings.push({
        title: finding,
        severity: 'medium',
        layer: 'security',
        summary: finding,
        evidenceIds: [],
        evidence: { kind: 'summary', available: false },
      });
    });
  }

  return findings;
}

/**
 * Build permissions view model
 */
function buildPermissions(raw: RawScanResult): PermissionsVM {
  const manifest = raw.manifest;
  const permsAnalysis = raw.permissions_analysis;

  // Support both raw API format (manifest.permissions as string[])
  // and formatted data (permissions as array of {name, description, risk})
  const formattedPerms = (raw as unknown as {
    permissions?: Array<{ name: string; description?: string; risk?: string }>
  }).permissions;

  let apiPermissions: string[] = manifest?.permissions || [];
  let hostPermissions: string[] = manifest?.host_permissions || [];

  // If formatted permissions exist, extract permission names
  if (formattedPerms && Array.isArray(formattedPerms) && formattedPerms.length > 0 && typeof formattedPerms[0] === 'object') {
    apiPermissions = formattedPerms.map(p => p.name || String(p));
  }

  // Identify high-risk permissions
  const highRiskPerms = [
    '<all_urls>', 'webRequest', 'webRequestBlocking', 'clipboardRead',
    'clipboardWrite', 'history', 'management', 'nativeMessaging',
    'debugger', 'cookies', 'tabs', 'webNavigation',
  ];
  const highRiskPermissions = apiPermissions.filter((p: string) =>
    highRiskPerms.some((hrp) => p.toLowerCase().includes(hrp.toLowerCase()))
  );

  // Find unreasonable permissions from analysis or formatted data
  const unreasonablePermissions: string[] = [];
  if (permsAnalysis?.permissions_details) {
    Object.entries(permsAnalysis.permissions_details).forEach(([name, details]) => {
      if (details && details.is_reasonable === false) {
        unreasonablePermissions.push(name);
      }
    });
  } else if (formattedPerms && Array.isArray(formattedPerms)) {
    // Formatted data has risk field - HIGH risk permissions are unreasonable
    formattedPerms.forEach(p => {
      if (typeof p === 'object' && p.risk === 'HIGH') {
        unreasonablePermissions.push(p.name);
      }
    });
  }

  // Identify broad host patterns
  const broadPatterns = ['<all_urls>', '*://*/*', 'http://*/*', 'https://*/*'];
  const broadHostPatterns = hostPermissions.filter((p: string) =>
    broadPatterns.some((bp) => p.includes(bp))
  );

  return {
    apiPermissions: apiPermissions.length > 0 ? apiPermissions : undefined,
    hostPermissions: hostPermissions.length > 0 ? hostPermissions : undefined,
    highRiskPermissions: highRiskPermissions.length > 0 ? highRiskPermissions : undefined,
    unreasonablePermissions: unreasonablePermissions.length > 0 ? unreasonablePermissions : undefined,
    broadHostPatterns: broadHostPatterns.length > 0 ? broadHostPatterns : undefined,
  };
}

// =============================================================================
// MAIN NORMALIZER
// =============================================================================

/**
 * Normalize a raw scan result into a ReportViewModel
 *
 * @param raw - The raw API response
 * @returns ReportViewModel - Normalized data for UI consumption
 * @throws Error if critical fields are missing (extensionId)
 */
export function normalizeScanResult(raw: RawScanResult): ReportViewModel {
  // Validate critical fields
  // Support both snake_case (raw API) and camelCase (formatted data)
  const extensionId = raw.extension_id || (raw as unknown as { extensionId?: string }).extensionId;
  if (!extensionId) {
    // console.error('[normalizeScanResult] Missing extension_id in raw result'); // prod: no console
    throw new Error('Invalid scan result: missing extension_id');
  }

  // Cast to support both raw API fields and formatted camelCase fields
  const formatted = raw as unknown as {
    name?: string;
    version?: string;
    securityScore?: number;
    riskLevel?: string;
  };

  // Chrome extension IDs are exactly 32 lowercase letters [a-p] - don't use as display name
  function looksLikeExtensionId(s: string | undefined | null): boolean {
    if (!s || typeof s !== 'string') return false;
    return /^[a-p]{32}$/.test(s.trim());
  }

  const isI18nPlaceholderStr = (s: string): boolean => /^__MSG_[A-Za-z0-9@_]+__$/.test(s.trim());
  const isRawJsonChaffStr = (s: string): boolean => {
    const t = s.trim();
    return t === '[]' || t === '{}' || t === 'null' || t === 'undefined';
  };

  const nameCandidates = [
    raw.extension_name,
    formatted.name,
    raw.metadata?.title,
    raw.metadata?.name,
    (raw.metadata as { chrome_stats?: { name?: string } })?.chrome_stats?.name,
    raw.manifest?.name,
  ].filter((n): n is string =>
    typeof n === 'string' &&
    n.trim() !== '' &&
    !looksLikeExtensionId(n) &&
    !isI18nPlaceholderStr(n) &&
    !isRawJsonChaffStr(n)
  );

  let resolvedName = nameCandidates[0] || null;

  // Fallback: derive name from one-liner/summary when it's in the form "Extension Name appears safe for general use"
  if (!resolvedName) {
    const oneLiner =
      (raw.report_view_model as { summary?: string })?.summary
      || (raw.summary as { one_liner?: string; summary?: string })?.one_liner
      || (raw.summary as { summary?: string })?.summary;
    if (typeof oneLiner === 'string' && oneLiner.trim()) {
      const match = oneLiner.match(/^(.+?)\s+(?:appears|is)\s+(?:safe|unsafe|not safe|for general use)/i)
        || oneLiner.match(/^(.+?)\s+for general use/i);
      if (match && match[1]) {
        const extracted = match[1].trim();
        if (extracted.length > 1 && !looksLikeExtensionId(extracted)) {
          resolvedName = extracted;
        }
      }
    }
  }

  // Build meta information (icon URL: use getExtensionIconUrl(extensionId) at display time)
  const meta: MetaVM = {
    extensionId,
    name: resolvedName || 'Unknown Extension',
    version: raw.manifest?.version || raw.metadata?.version || formatted.version,
    updatedAt: raw.metadata?.last_updated,
    users: raw.metadata?.user_count,
    rating: raw.metadata?.rating,
    ratingCount: raw.metadata?.ratings_count,
    storeUrl: raw.url,
    scanTimestamp: raw.timestamp,
  };

  const selectedDecision = readScanDecision(raw);
  const decision = normalizeDecision(selectedDecision?.verdict);
  const limitations = readScanLimitations(raw);

  // The API no longer serves a score (7.7): each layer's band is the decision
  // table's level for that dimension. A dimension it did not assess, or could
  // not analyze at all, shows as not assessed ('NA'), never as low; one it
  // analyzed only in part is never shown as good.
  const table = readDecisionTable(raw);
  const LEVEL_BAND: Record<string, ScoreBand> = { none: 'GOOD', note: 'GOOD', concern: 'WARN', violation: 'BAD' };
  const layerBand = (dimension: 'security' | 'privacy' | 'governance'): ScoreBand => {
    const assessment = table?.assessments.find((a: { dimension: string }) => a.dimension === dimension);
    if (!assessment || assessment.coverage === 'none') return 'NA';
    const band = LEVEL_BAND[assessment.level] ?? 'NA';
    return assessment.coverage === 'partial' && band === 'GOOD' ? 'WARN' : band;
  };

  // The headline band reflects the authoritative verdict: the served risk
  // level, floored by the verdict, so a BLOCK or NEEDS_REVIEW never shows green.
  const riskLevelBand = bandFromRiskLevel(
    coherentRiskLevel(selectedDecision?.verdict, raw.overall_risk ?? raw.risk_level)
  );
  // An allowed report without a served risk level is shown as good.
  const overallEffectiveBand = computeEffectiveBand(
    riskLevelBand ?? (decision === 'ALLOW' ? 'GOOD' : 'NA'),
    gateDecisionToBand(decision),
  );

  const scores: ScoresVM = {
    security: { score: null, band: layerBand('security'), confidence: null },
    privacy: { score: null, band: layerBand('privacy'), confidence: null },
    governance: { score: null, band: layerBand('governance'), confidence: null },
    overall: {
      score: null,
      band: overallEffectiveBand,
      confidence: null,
    },
    decision,
    reasons: selectedDecision?.reasons ?? [],
    insufficientData: limitations.insufficient,
    decisionAuthority: selectedDecision?.authority ?? null,
  };

  // The engine's per-layer factors are not served; the table's findings are
  // listed by layer in extractFindingsByLayer.
  const factorsByLayer: FactorsByLayerVM = { security: [], privacy: [], governance: [] };

  // Build key findings
  const keyFindings = buildKeyFindings(raw);

  // Build permissions
  const permissions = buildPermissions(raw);

  // Build evidence index
  const evidenceIndex = buildEvidenceIndex(raw);

  // Map consumer insights (from backend report_view_model or top-level fallback)
  const consumerRaw = raw?.report_view_model?.consumer_insights || raw?.consumer_insights;
  const consumerInsights: ConsumerInsights | undefined = (
    !limitations.scoped && consumerRaw && typeof consumerRaw === 'object'
  ) ? {
    safety_label: Array.isArray(consumerRaw.safety_label) ? consumerRaw.safety_label : [],
    scenarios: Array.isArray(consumerRaw.scenarios) ? consumerRaw.scenarios : [],
    top_drivers: Array.isArray(consumerRaw.top_drivers) ? consumerRaw.top_drivers : [],
  } : undefined;

  const pd = raw.publisher_disclosures;
  const publisherDisclosures = pd
    ? {
        trader_status: (pd.trader_status === 'TRADER' || pd.trader_status === 'NON_TRADER'
          ? pd.trader_status
          : 'UNKNOWN') as 'TRADER' | 'NON_TRADER' | 'UNKNOWN',
        developer_website_url: pd.developer_website_url ?? null,
        support_email: pd.support_email ?? null,
        privacy_policy_url: pd.privacy_policy_url ?? null,
        user_count: pd.user_count ?? null,
        rating_value: pd.rating_value ?? null,
        rating_count: pd.rating_count ?? null,
        last_updated_iso: pd.last_updated_iso ?? null,
      }
    : undefined;

  return {
    meta,
    scores,
    factorsByLayer,
    keyFindings,
    permissions,
    evidenceIndex,
    consumerInsights,
    publisherDisclosures,
  };
}

/**
 * Safe normalizer that returns null instead of throwing
 * Use this when you want to handle missing data gracefully
 */
export function normalizeScanResultSafe(raw: RawScanResult | null | undefined): ReportViewModel | null {
  if (!raw) {
    // console.warn('[normalizeScanResultSafe] Received null or undefined raw result'); // prod: no console
    return null;
  }

  try {
    return normalizeScanResult(raw);
  } catch (error) {
    // console.error('[normalizeScanResultSafe] Failed to normalize scan result:', error); // prod: no console
    return null;
  }
}

/**
 * Create an empty/placeholder view model for loading states
 */
export function createEmptyReportViewModel(extensionId: string = ''): ReportViewModel {
  return {
    meta: {
      extensionId,
      name: 'Loading...',
    },
    scores: {
      security: { score: null, band: 'NA', confidence: null },
      privacy: { score: null, band: 'NA', confidence: null },
      governance: { score: null, band: 'NA', confidence: null },
      overall: { score: null, band: 'NA', confidence: null },
      decision: null,
      reasons: [],
    },
    factorsByLayer: {
      security: [],
      privacy: [],
      governance: [],
    },
    keyFindings: [],
    permissions: {},
    evidenceIndex: {},
  };
}

/**
 * Collect all evidence IDs referenced in the view model
 */
export function collectReferencedEvidenceIds(vm: ReportViewModel): string[] {
  const ids = new Set<string>();

  // From factors
  [...vm.factorsByLayer.security, ...vm.factorsByLayer.privacy, ...vm.factorsByLayer.governance]
    .forEach((factor) => {
      factor.evidenceIds.forEach((id) => ids.add(id));
    });

  // From key findings
  vm.keyFindings.forEach((finding) => {
    finding.evidenceIds.forEach((id) => ids.add(id));
  });

  return Array.from(ids);
}

/**
 * Validate evidence integrity - warns if evidence_ids are referenced but evidenceIndex is empty
 * Call this after normalization to detect data issues early
 */
export function validateEvidenceIntegrity(vm: ReportViewModel): {
  valid: boolean;
  warnings: string[];
} {
  const warnings: string[] = [];
  const referencedIds = collectReferencedEvidenceIds(vm);
  const indexKeys = Object.keys(vm.evidenceIndex);

  // Check if evidence_ids exist but evidenceIndex is empty
  if (referencedIds.length > 0 && indexKeys.length === 0) {
    const warning = `Evidence IDs exist (${referencedIds.length}) but evidenceIndex is empty`;
    // console.warn(`[validateEvidenceIntegrity] ${warning}`); // prod: no console
    warnings.push(warning);
  }

  // Check for orphaned evidence IDs (referenced but not in index)
  const orphanedIds = referencedIds.filter((id) => !vm.evidenceIndex[id]);
  if (orphanedIds.length > 0 && indexKeys.length > 0) {
    const warning = `${orphanedIds.length} evidence ID(s) referenced but not found in evidenceIndex: ${orphanedIds.slice(0, 3).join(', ')}${orphanedIds.length > 3 ? '...' : ''}`;
    // console.warn(`[validateEvidenceIntegrity] ${warning}`); // prod: no console
    warnings.push(warning);
  }

  return {
    valid: warnings.length === 0,
    warnings,
  };
}

/**
 * Check if we're in development mode
 */
export function isDevelopmentMode(): boolean {
  try {
    // Vite dev mode check
    return import.meta.env?.DEV === true || import.meta.env?.MODE === 'development';
  } catch {
    // Fallback for non-Vite environments
    return process.env.NODE_ENV === 'development';
  }
}

// Default export
export default normalizeScanResult;
