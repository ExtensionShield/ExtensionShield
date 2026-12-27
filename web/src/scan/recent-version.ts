/**
 * The version of the "Recent scans" list: the time of the newest scan whose
 * report this server has shown. A finished scan opens its report, so the
 * version moves once for each new scan and the list is read again.
 *
 * Only a report from the last few minutes counts. An older one is already in
 * the cached list, so opening old reports never causes a read.
 */
const FRESH_MS = 10 * 60 * 1000;
const CLOCK_SKEW_MS = 60 * 1000;

// On globalThis, because the report page and the scan page can be bundled apart.
const store = globalThis as typeof globalThis & { __esNewestScan?: number };

export function noteReport(scannedAt: string | null, now = Date.now()): void {
  const at = scannedAt ? Date.parse(scannedAt) : NaN;
  if (Number.isNaN(at) || at > now + CLOCK_SKEW_MS || now - at > FRESH_MS) return;
  if (at > (store.__esNewestScan ?? 0)) store.__esNewestScan = at;
}

export function listVersion(): string {
  return String(store.__esNewestScan ?? 0);
}
