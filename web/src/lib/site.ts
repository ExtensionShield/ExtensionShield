/** Canonical public origin. Canonicals and Open Graph URLs always use this, never the host that served the request. */
export const SITE = "https://extensionshield.com";
export const SITE_NAME = "ExtensionShield";
export const GITHUB_URL = "https://github.com/ExtensionShield/ExtensionShield";
/** Our extension on the Chrome Web Store. Its rating and reviews come from Drupal. */
const LISTING = "https://chromewebstore.google.com/detail/extension-shield/lgfembekgpcfapeemgalpeefnlikpobd";
export const EXTENSION_LISTING = { url: LISTING, reviewsUrl: `${LISTING}/reviews` };
export const OG_IMAGE = `${SITE}/_web/og.png`;
export const ORGANIZATION_LOGO = `${SITE}/_web/extension-shield-logo.png`;

/** Matches the current site's title rule (frontend/src/utils/seoUtils.js getPageTitle). */
export const pageTitle = (title: string) => (title.includes(SITE_NAME) ? title : `${title} | ${SITE_NAME}`);
