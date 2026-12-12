/**
 * Published-content contract, version 1.
 *
 * This is the ONLY shape the public frontend reads. Any content source (the
 * approved fixture today, headless Drupal later, or a future CMS) must supply
 * exactly this. Nothing in the app imports a CMS SDK or a CMS-specific type.
 *
 * Rules that keep the boundary narrow:
 *  - Text only. No field carries HTML, so the renderer never needs
 *    dangerouslySetInnerHTML and a compromised editor account cannot inject
 *    markup or script into extensionshield.com.
 *  - Only published content. Drafts, revisions under review and previews are
 *    never part of this contract; preview is a separate, authenticated path.
 *  - URLs are validated: sources must be http(s); internal links must be
 *    same-site paths ("/..."), never protocol-relative.
 */

export const CONTRACT_VERSION = 1 as const;

export type Collection = "guide";

export type Block =
  | { type: "p"; text: string }
  | { type: "h3"; text: string }
  | { type: "list"; ordered?: boolean; items: string[] }
  | { type: "table"; caption?: string; columns: string[]; rows: string[][] }
  | { type: "code"; language?: string; caption?: string; code: string }
  | { type: "callout"; variant: "note" | "warning" | "key"; title?: string; text?: string }
  | { type: "stat"; items: { value: string; label: string }[] }
  | { type: "steps"; items: { title?: string; text?: string }[] };

export interface Section {
  id: string;
  heading: string;
  blocks: Block[];
}

export interface Author {
  name: string;
  jobTitle?: string;
  url?: string;
  sameAs?: string[];
}

export interface Source {
  title: string;
  publisher?: string;
  url?: string;
  date?: string;
}

export interface PublishedContent {
  contractVersion: typeof CONTRACT_VERSION;
  /** Stable id from the content source. */
  id: string;
  /** The exact approved revision this payload was built from. */
  revisionId: string;
  status: "published";
  collection: Collection;
  slug: string;
  /** Public URL path. Must equal the collection path for the slug. */
  path: string;
  title: string;
  description: string;
  category: string;
  /** Taxonomy term slugs owned by the CMS. */
  topics: string[];
  datePublished: string;
  dateModified: string;
  readingTimeMinutes?: number;
  author?: Author;
  keyFindings: string[];
  sections: Section[];
  sources: Source[];
  faq: { q: string; a: string }[];
  internalLinks: { label: string; href: string }[];
}

export class ContractError extends Error {
  constructor(where: string, message: string) {
    super(`content contract: ${where}: ${message}`);
    this.name = "ContractError";
  }
}

const SLUG = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const ANCHOR = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const ISO_DATE = /^\d{4}-\d{2}-\d{2}$/;

export function isGuideSlug(value: unknown): value is string {
  return typeof value === "string" && SLUG.test(value);
}

export const collectionPath = (collection: Collection, slug: string) =>
  `/${collection === "guide" ? "guides" : collection}/${slug}`;

function str(v: unknown, where: string, { optional = false } = {}): string | undefined {
  if (v === undefined && optional) return undefined;
  if (typeof v !== "string" || v.trim() === "") throw new ContractError(where, "expected non-empty string");
  return v;
}

function arr(v: unknown, where: string): unknown[] {
  if (!Array.isArray(v)) throw new ContractError(where, "expected array");
  return v;
}

function httpUrl(v: unknown, where: string): string {
  const s = str(v, where)!;
  let u: URL;
  try {
    u = new URL(s);
  } catch {
    throw new ContractError(where, "not a valid URL");
  }
  if (u.protocol !== "https:" && u.protocol !== "http:") throw new ContractError(where, "only http(s) URLs allowed");
  return s;
}

function sitePath(v: unknown, where: string): string {
  const s = str(v, where)!;
  if (!s.startsWith("/") || s.startsWith("//") || s.includes("\\") || /[\t\r\n]/.test(s)) {
    throw new ContractError(where, "internal links must be same-site paths starting with a single /");
  }
  return s;
}

function block(b: unknown, where: string): Block {
  if (!b || typeof b !== "object") throw new ContractError(where, "expected object");
  const o = b as Record<string, unknown>;
  switch (o.type) {
    case "p":
    case "h3":
      return { type: o.type, text: str(o.text, `${where}.text`)! };
    case "list":
      return {
        type: "list",
        ...(o.ordered === true ? { ordered: true } : {}),
        items: arr(o.items, `${where}.items`).map((x, i) => str(x, `${where}.items[${i}]`)!),
      };
    case "table":
      return {
        type: "table",
        ...(o.caption !== undefined ? { caption: str(o.caption, `${where}.caption`)! } : {}),
        columns: arr(o.columns, `${where}.columns`).map((x, i) => str(x, `${where}.columns[${i}]`)!),
        rows: arr(o.rows, `${where}.rows`).map((r, i) =>
          arr(r, `${where}.rows[${i}]`).map((c, j) => {
            if (typeof c !== "string") throw new ContractError(`${where}.rows[${i}][${j}]`, "expected string");
            return c;
          }),
        ),
      };
    case "code":
      return {
        type: "code",
        ...(o.language !== undefined ? { language: str(o.language, `${where}.language`)! } : {}),
        ...(o.caption !== undefined ? { caption: str(o.caption, `${where}.caption`)! } : {}),
        code: str(o.code, `${where}.code`)!,
      };
    case "callout": {
      const variant = o.variant;
      if (variant !== "note" && variant !== "warning" && variant !== "key") {
        throw new ContractError(`${where}.variant`, "expected note | warning | key");
      }
      return {
        type: "callout",
        variant,
        ...(o.title !== undefined ? { title: str(o.title, `${where}.title`)! } : {}),
        ...(o.text !== undefined ? { text: str(o.text, `${where}.text`)! } : {}),
      };
    }
    case "stat":
      return {
        type: "stat",
        items: arr(o.items, `${where}.items`).map((x, i) => {
          const it = x as Record<string, unknown>;
          return { value: str(it?.value, `${where}.items[${i}].value`)!, label: str(it?.label, `${where}.items[${i}].label`)! };
        }),
      };
    case "steps":
      return {
        type: "steps",
        items: arr(o.items, `${where}.items`).map((x, i) => {
          const it = x as Record<string, unknown>;
          return {
            ...(it?.title !== undefined ? { title: str(it.title, `${where}.items[${i}].title`)! } : {}),
            ...(it?.text !== undefined ? { text: str(it.text, `${where}.items[${i}].text`)! } : {}),
          };
        }),
      };
    default:
      throw new ContractError(`${where}.type`, `unsupported block type ${JSON.stringify(o.type)}`);
  }
}

/**
 * Validate an untrusted payload against the contract. Throws ContractError on
 * the first violation; returns a normalized copy (unknown keys dropped).
 */
export function parsePublishedContent(input: unknown): PublishedContent {
  if (!input || typeof input !== "object") throw new ContractError("root", "expected object");
  const o = input as Record<string, unknown>;

  if (o.contractVersion !== CONTRACT_VERSION) throw new ContractError("contractVersion", `expected ${CONTRACT_VERSION}`);
  if (o.status !== "published") throw new ContractError("status", "only published content is accepted");
  if (o.collection !== "guide") throw new ContractError("collection", "unsupported collection");

  const slug = str(o.slug, "slug")!;
  if (!isGuideSlug(slug)) throw new ContractError("slug", "must be lowercase kebab-case");
  const path = str(o.path, "path")!;
  if (path !== collectionPath(o.collection, slug)) throw new ContractError("path", "must equal the collection path for the slug");

  for (const k of ["datePublished", "dateModified"] as const) {
    if (!ISO_DATE.test(str(o[k], k)!)) throw new ContractError(k, "expected YYYY-MM-DD");
  }

  const seen = new Set<string>();
  const sections = arr(o.sections, "sections").map((s, i) => {
    const so = (s ?? {}) as Record<string, unknown>;
    const id = str(so.id, `sections[${i}].id`)!;
    if (!ANCHOR.test(id)) throw new ContractError(`sections[${i}].id`, "anchor must be lowercase kebab-case");
    if (seen.has(id)) throw new ContractError(`sections[${i}].id`, "duplicate anchor");
    seen.add(id);
    return {
      id,
      heading: str(so.heading, `sections[${i}].heading`)!,
      blocks: arr(so.blocks, `sections[${i}].blocks`).map((b, j) => block(b, `sections[${i}].blocks[${j}]`)),
    };
  });
  if (sections.length === 0) throw new ContractError("sections", "at least one section required");

  let author: Author | undefined;
  if (o.author !== undefined) {
    const a = o.author as Record<string, unknown>;
    author = {
      name: str(a?.name, "author.name")!,
      ...(a.jobTitle !== undefined ? { jobTitle: str(a.jobTitle, "author.jobTitle")! } : {}),
      ...(a.url !== undefined ? { url: httpUrl(a.url, "author.url") } : {}),
      ...(a.sameAs !== undefined ? { sameAs: arr(a.sameAs, "author.sameAs").map((x, i) => httpUrl(x, `author.sameAs[${i}]`)) } : {}),
    };
  }

  const rt = o.readingTimeMinutes;
  if (rt !== undefined && (typeof rt !== "number" || !Number.isInteger(rt) || rt <= 0)) {
    throw new ContractError("readingTimeMinutes", "expected positive integer");
  }

  return {
    contractVersion: CONTRACT_VERSION,
    id: str(o.id, "id")!,
    revisionId: str(o.revisionId, "revisionId")!,
    status: "published",
    collection: o.collection,
    slug,
    path,
    title: str(o.title, "title")!,
    description: str(o.description, "description")!,
    category: str(o.category, "category")!,
    topics: arr(o.topics, "topics").map((t, i) => {
      const s = str(t, `topics[${i}]`)!;
      if (!SLUG.test(s)) throw new ContractError(`topics[${i}]`, "term slugs must be lowercase kebab-case");
      return s;
    }),
    datePublished: o.datePublished as string,
    dateModified: o.dateModified as string,
    ...(rt !== undefined ? { readingTimeMinutes: rt as number } : {}),
    ...(author ? { author } : {}),
    keyFindings: arr(o.keyFindings, "keyFindings").map((x, i) => str(x, `keyFindings[${i}]`)!),
    sections,
    sources: arr(o.sources, "sources").map((s, i) => {
      const so = (s ?? {}) as Record<string, unknown>;
      return {
        title: str(so.title, `sources[${i}].title`)!,
        ...(so.publisher !== undefined ? { publisher: str(so.publisher, `sources[${i}].publisher`)! } : {}),
        ...(so.url !== undefined ? { url: httpUrl(so.url, `sources[${i}].url`) } : {}),
        ...(so.date !== undefined ? { date: str(so.date, `sources[${i}].date`)! } : {}),
      };
    }),
    faq: arr(o.faq, "faq").map((f, i) => {
      const fo = (f ?? {}) as Record<string, unknown>;
      return { q: str(fo.q, `faq[${i}].q`)!, a: str(fo.a, `faq[${i}].a`)! };
    }),
    internalLinks: arr(o.internalLinks, "internalLinks").map((l, i) => {
      const lo = (l ?? {}) as Record<string, unknown>;
      return { label: str(lo.label, `internalLinks[${i}].label`)!, href: sitePath(lo.href, `internalLinks[${i}].href`) };
    }),
  };
}
