/**
 * The verdict's wording, and whether there is a report to show at all. Every
 * value is read from data the API already returns.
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

/** Whether the scan captured the code, the manifest, the listing or network results. */
function hasEvidence(payload: Rec): boolean {
  const sp = prop(payload.governance_bundle, 'signal_pack') || payload.signal_pack;
  const sast = prop(sp, 'sast') || payload.sast_results;
  const coverage = readCoverageStatus(payload, sast);
  const code = Boolean(sast) && !prop(sast, 'scan_error') &&
    (coverage === 'complete' || coverage === 'partial' || coverage === 'outdated' ||
      (!coverage && Number(prop(sast, 'files_scanned') ?? prop(sast, 'filesScanned')) > 0));
  const some = (source: unknown, keys: string[]) => keys.some((key) => prop(source, key) != null);
  return code ||
    prop(prop(sp, 'network'), 'enabled') === true ||
    some(payload.metadata, ['user_count', 'rating', 'version']) ||
    some(payload.manifest, ['manifest_version', 'name', 'version', 'permissions', 'host_permissions']);
}

export interface ScanAvailability {
  available: boolean;
  unavailable: boolean;
  reason: string | null;
}

/**
 * Decide whether a scan result represents an extension we could actually
 * analyze. A definitively UNAVAILABLE extension — acquisition failed AND no real
 * evidence of any kind was captured — must not render a normal report. A failed scan that DID capture real evidence (e.g. the
 * store listing) is a legitimate partial report and stays available.
 *
 * Derived entirely from existing payload fields; it never invents a verdict. A valid/`completed` scan (even a
 * historical one being served) is always available.
 */
export function resolveScanAvailability(raw: unknown): ScanAvailability {
  if (!raw || typeof raw !== 'object') {
    return { available: true, unavailable: false, reason: null };
  }
  const payload = raw as Rec;
  const acquisitionFailed = String(payload.status || '').toLowerCase() === 'failed';
  const unavailable = acquisitionFailed && !hasEvidence(payload);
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
