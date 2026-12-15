/**
 * Formatted text: paragraphs and lists with links, bold, italic and code.
 *
 * Drupal stores it as restricted HTML and publishes it as these typed nodes
 * (RichText.php), so the website renders React elements and never editor
 * markup. Anything outside this set fails validation instead of being
 * dropped. Links may be https/http, mailto or same-site paths.
 */

export type RichInline =
  | string
  | { tag: "strong" | "em" | "code"; children: RichInline[] }
  | { tag: "a"; href: string; children: RichInline[] }
  | { tag: "br" };

export type RichBlock =
  | { tag: "p"; children: RichInline[] }
  | { tag: "ul" | "ol"; children: { tag: "li"; children: RichInline[] }[] };

const EMAIL = /^[^\s@<>()[\]\\,;:"]+@[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/i;

/** True for https/http URLs, mailto: an address, or a same-site path. */
export function isRichHref(href: string): boolean {
  if (/[\s\\]/.test(href)) return false;
  if (href.startsWith("/")) return !href.startsWith("//");
  if (href.startsWith("mailto:")) return EMAIL.test(href.slice(7));
  const url = URL.parse(href);
  return url !== null && (url.protocol === "https:" || url.protocol === "http:") && url.hostname !== "";
}

export class RichTextError extends Error {}

const record = (v: unknown, where: string): Record<string, unknown> => {
  if (!v || typeof v !== "object" || Array.isArray(v)) throw new RichTextError(`${where}: expected an object`);
  return v as Record<string, unknown>;
};

const list = (v: unknown, where: string): unknown[] => {
  if (!Array.isArray(v) || v.length === 0) throw new RichTextError(`${where}: expected a non-empty array`);
  return v;
};

function inline(v: unknown, where: string): RichInline {
  if (typeof v === "string") {
    if (v === "") throw new RichTextError(`${where}: empty text`);
    return v;
  }
  const o = record(v, where);
  switch (o.tag) {
    case "br":
      return { tag: "br" };
    case "strong":
    case "em":
    case "code":
      return { tag: o.tag, children: inlines(o.children, `${where}.children`) };
    case "a":
      if (typeof o.href !== "string" || !isRichHref(o.href)) {
        throw new RichTextError(`${where}.href: links must be https://, mailto: or a site path`);
      }
      return { tag: "a", href: o.href, children: inlines(o.children, `${where}.children`) };
    default:
      throw new RichTextError(`${where}.tag: ${JSON.stringify(o.tag)} is not allowed inside text`);
  }
}

const inlines = (v: unknown, where: string) => list(v, where).map((c, i) => inline(c, `${where}[${i}]`));

/** Validates untrusted formatted text and returns a normalized copy. */
export function parseRichText(v: unknown, where: string): RichBlock[] {
  return list(v, where).map((b, i) => {
    const at = `${where}[${i}]`;
    const o = record(b, at);
    if (o.tag === "p") return { tag: "p", children: inlines(o.children, `${at}.children`) };
    if (o.tag === "ul" || o.tag === "ol") {
      return {
        tag: o.tag,
        children: list(o.children, `${at}.children`).map((item, j) => {
          const li = record(item, `${at}.children[${j}]`);
          if (li.tag !== "li") throw new RichTextError(`${at}.children[${j}].tag: a list may only contain list items`);
          return { tag: "li", children: inlines(li.children, `${at}.children[${j}].children`) };
        }),
      };
    }
    throw new RichTextError(`${at}.tag: start every block with a paragraph or a list`);
  });
}
