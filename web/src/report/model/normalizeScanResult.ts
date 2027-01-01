/**
 * The store listing's facts and the publisher's disclosures, from a scan
 * detail response. The verdict and the findings are
 * read by reportLead.ts and findings.ts; nothing here is a level or a score.
 */
import type { MetaVM, RawScanResult, ReportViewModel } from './reportTypes';

/**
 * Normalize a code-evidence path for DISPLAY: strip any local/machine prefix so
 * only the extension/archive-relative path is shown (e.g.
 * "/Users/…/extensions_storage/extracted_xxx/js/background.js" -> "js/background.js").
 * Never returns a string containing "/Users/", "/home/", a drive root,
 * "extensions_storage" or "extracted_".
 */
export function toRelativeEvidencePath(path: unknown): string {
  if (typeof path !== 'string' || !path) return '';
  const s = path.replace(/\\/g, '/');
  // Prefer the archive-relative tail after the extraction dir.
  const extracted = s.match(/(?:^|\/)extracted_[^/]*\/(.+)$/);
  if (extracted) return extracted[1] ?? '';
  const storage = s.match(/(?:^|\/)extensions_storage\/(.+)$/);
  if (storage) return storage[1] ?? '';
  // Any remaining absolute/local path -> keep only the basename to avoid leaks.
  if (s.startsWith('/') || /^[a-zA-Z]:\//.test(s) || /\/(?:Users|home)\//i.test(s)) {
    return s.split('/').filter(Boolean).pop() || '';
  }
  return s;
}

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
    throw new Error('Invalid scan result: missing extension_id');
  }

  // Cast to support both raw API fields and formatted camelCase fields
  const formatted = raw as unknown as {
    name?: string;
    version?: string;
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
    publisherDisclosures,
  };
}

/**
 * Safe normalizer that returns null instead of throwing
 * Use this when you want to handle missing data gracefully
 */
export function normalizeScanResultSafe(raw: RawScanResult | null | undefined): ReportViewModel | null {
  if (!raw) {
    return null;
  }

  try {
    return normalizeScanResult(raw);
  } catch {
    return null;
  }
}
