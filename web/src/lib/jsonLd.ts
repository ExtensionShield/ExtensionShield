/**
 * Serialize structured data for a <script type="application/ld+json"> tag.
 * JSON.stringify alone is not safe inside HTML: a string containing
 * "</script>" would close the tag. Escape the characters that matter.
 */
export function serializeJsonLd(data: unknown): string {
  return JSON.stringify(data)
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/&/g, "\\u0026")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}
