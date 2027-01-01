/** The parts of a scan detail response that normalizeScanResult.ts reads, and what it makes of them. */

interface RawDisclosures {
  trader_status?: 'TRADER' | 'NON_TRADER' | 'UNKNOWN';
  developer_website_url?: string | null;
  support_email?: string | null;
  privacy_policy_url?: string | null;
  user_count?: number | null;
  rating_value?: number | null;
  rating_count?: number | null;
  last_updated_iso?: string | null;
}

export interface RawScanResult {
  extension_id?: string;
  extension_name?: string;
  url?: string;
  timestamp?: string;
  /** From the Chrome Web Store. */
  metadata?: {
    title?: string;
    name?: string;
    user_count?: number;
    rating?: number;
    ratings_count?: number;
    last_updated?: string;
    version?: string;
  };
  manifest?: { name?: string; version?: string; permissions?: string[] };
  publisher_disclosures?: RawDisclosures;
  summary?: { one_liner?: string; summary?: string };
  report_view_model?: { summary?: unknown };
}

/** The store listing's facts. */
export interface MetaVM {
  extensionId: string;
  name: string;
  version?: string;
  updatedAt?: string;
  users?: number;
  rating?: number;
  ratingCount?: number;
  storeUrl?: string;
  scanTimestamp?: string;
}

/** What the publisher says on the store listing. */
type PublisherDisclosuresVM = Required<RawDisclosures>;

export interface ReportViewModel {
  meta: MetaVM;
  publisherDisclosures?: PublisherDisclosuresVM;
}
