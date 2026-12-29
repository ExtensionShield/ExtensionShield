import type { IconName } from "@/components/report/Icons";

/** How the made-up extensions are drawn on the homepage's shelves. */
export const EXAMPLE_ICON: Record<string, IconName> = {
  "example-pdf-tool": "file",
  "example-tab-manager": "list",
  "example-new-tab-page": "chart",
  "example-coupon-finder": "store",
};

/** "Example tab manager" becomes "Tab manager". */
export const shortName = (name: string) => name.replace(/^Example (.)/, (_, c: string) => c.toUpperCase());
