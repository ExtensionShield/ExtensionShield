import type { Metadata } from "next";
import { OG_IMAGE, SITE, SITE_NAME, pageTitle } from "@/lib/site";

/** Metadata for the scan pages. Reports and scan states are never indexed (routing-manifest noindex). */
export function scanMetadata({ path, title, description, index }: {
  path: string;
  title: string;
  description: string;
  index: boolean;
}): Metadata {
  const url = `${SITE}${path}`;
  const full = pageTitle(title);
  return {
    title: { absolute: full },
    description,
    alternates: { canonical: url },
    robots: index ? undefined : { index: false, follow: true },
    openGraph: { type: "website", url, title: full, description, siteName: SITE_NAME, images: [{ url: OG_IMAGE, width: 1200, height: 630 }] },
    twitter: { card: "summary_large_image", title: full, description, images: [OG_IMAGE] },
  };
}
