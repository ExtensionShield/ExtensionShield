import type { MetadataRoute } from "next";
import { SITE } from "@/lib/site";

/**
 * Pages that must stay out of the index (settings, sign-in, scan reports,
 * history) and removed pages (/debug/theme, 410) are NOT disallowed, unlike
 * the current site's robots.txt: a crawler has to fetch them to see the
 * noindex header (routing-manifest.json, added at the edge) or the 410. Only this app's own endpoints are closed;
 * the scanner's /api stays open so Google can render the scan pages.
 */
export default function robots(): MetadataRoute.Robots {
  return {
    rules: [{ userAgent: "*", allow: "/", disallow: ["/api/drupal/", "/api/preview"] }],
    sitemap: `${SITE}/sitemap.xml`,
  };
}
