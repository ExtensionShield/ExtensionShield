import { SITE } from "@/lib/site";

/**
 * Google Tag Manager and Google Ads: the same container and tag as the
 * current site (frontend/index.html). These IDs are not secrets. Google's
 * snippet puts them in every page that loads the tags, and the current site
 * shows them in its HTML today.
 *
 * The tags load only on the public hostname, so Railway's own address,
 * editor previews and local copies send nothing to Google or to the
 * scanner's page-view counter.
 */
export const GTM_ID = "GTM-KRVC2ZDH";
export const GOOGLE_ADS_ID = "AW-17954318055";
export const ANALYTICS_HOST = new URL(SITE).hostname;

export const analyticsEnabled = (hostname: string) => hostname === ANALYTICS_HOST;

/** Same endpoint and body as the current site's page-view counter. */
export const PAGEVIEW_ENDPOINT = "/api/telemetry/pageview";
