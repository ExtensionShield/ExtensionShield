/**
 * Published-content contract, version 1.
 *
 * This is the ONLY shape the public frontend reads. Any content source (the
 * approved fixture today, headless Drupal later, or a future CMS) must supply
 * exactly this. Nothing in the app imports a CMS SDK or a CMS-specific type.
 *
 * Rules that keep the boundary narrow:
 *  - No field carries HTML. Formatted text arrives as typed nodes
 *    (rich-text.ts), so the renderer never needs dangerouslySetInnerHTML
 *    and a compromised editor account cannot inject markup or script into
 *    extensionshield.com.
 *  - Only published content. Drafts, revisions under review and previews are
 *    never part of this contract; preview is a separate, authenticated path.
 *  - URLs are validated: sources must be http(s); internal links must be
 *    same-site paths ("/..."), never protocol-relative.
 */

import { RichTextError, parseRichText, type RichBlock } from "./rich-text";

const CONTRACT_VERSION = 1 as const;

/** Article collections and the public path each is served under. */
export const COLLECTIONS = { guide: "guides", research: "research", "case-study": "research/case-studies" } as const;

/** The Drupal read API addresses a collection by one path segment. */
export const COLLECTION_API = { guide: "guides", research: "research", "case-study": "case-studies" } as const;
export type Collection = keyof typeof COLLECTIONS;

export const isCollection = (value: unknown): value is Collection =>
  typeof value === "string" && Object.hasOwn(COLLECTIONS, value);

export type Block =
  | { type: "p"; text: string }
  | { type: "rich"; content: RichBlock[] }
  | { type: "h3"; text: string }
  | { type: "list"; ordered?: boolean; items: string[] }
  | { type: "table"; caption?: string; columns: string[]; rows: string[][] }
  | { type: "code"; language?: string; caption?: string; code: string }
  | { type: "callout"; variant: "note" | "warning" | "key"; title?: string; text?: string }
  | { type: "stat"; items: { value: string; label: string }[] }
  | { type: "steps"; items: { title?: string; text?: string }[] }
  | { type: "cards"; items: Card[] };

/** A titled card, optionally linking to a site path or an external http(s) URL. */
export interface Card {
  title: string;
  text: string;
  href?: string;
  tag?: string;
  chips?: string[];
  /** The card's goals, listed under a "Goals" label as on the current GSoC ideas page. */
  points?: string[];
}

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
  /** The browser-tab and search-result title, when it differs from the headline. */
  searchTitle?: string;
  description: string;
  category: string;
  datePublished: string;
  dateModified: string;
  readingTimeMinutes?: number;
  author?: Author;
  keyFindings: string[];
  sections: Section[];
  sources: Source[];
  faq: Faq[];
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

export const collectionIndexPath = (collection: Collection) => `/${COLLECTIONS[collection]}`;

export const collectionPath = (collection: Collection, slug: string) => `${collectionIndexPath(collection)}/${slug}`;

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

/** A same-site path or an absolute http(s) URL. */
function linkTarget(v: unknown, where: string): string {
  const s = str(v, where)!;
  return s.startsWith("/") ? sitePath(s, where) : httpUrl(s, where);
}

/** Optional string list: absent or empty both mean "none". */
function strings(v: unknown, where: string): string[] | undefined {
  if (v === undefined || v === null) return undefined;
  const items = arr(v, where).map((x, i) => str(x, `${where}[${i}]`)!);
  return items.length ? items : undefined;
}

function card(c: unknown, where: string): Card {
  const o = (c ?? {}) as Record<string, unknown>;
  const chips = strings(o.chips, `${where}.chips`);
  const points = strings(o.points, `${where}.points`);
  return {
    title: str(o.title, `${where}.title`)!,
    text: str(o.text, `${where}.text`)!,
    ...(o.href !== undefined && o.href !== null ? { href: linkTarget(o.href, `${where}.href`) } : {}),
    ...(o.tag !== undefined && o.tag !== null ? { tag: str(o.tag, `${where}.tag`)! } : {}),
    ...(chips ? { chips } : {}),
    ...(points ? { points } : {}),
  };
}

function block(b: unknown, where: string): Block {
  if (!b || typeof b !== "object") throw new ContractError(where, "expected object");
  const o = b as Record<string, unknown>;
  switch (o.type) {
    case "p":
    case "h3":
      return { type: o.type, text: str(o.text, `${where}.text`)! };
    case "rich":
      try {
        return { type: "rich", content: parseRichText(o.content, `${where}.content`) };
      } catch (error) {
        if (error instanceof RichTextError) throw new ContractError(where, error.message);
        throw error;
      }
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
    case "cards": {
      const items = arr(o.items, `${where}.items`).map((x, i) => card(x, `${where}.items[${i}]`));
      if (!items.length) throw new ContractError(`${where}.items`, "add at least one card");
      return { type: "cards", items };
    }
    default:
      throw new ContractError(`${where}.type`, `unsupported block type ${JSON.stringify(o.type)}`);
  }
}

function parseSections(v: unknown): Section[] {
  const seen = new Set<string>();
  return arr(v, "sections").map((s, i) => {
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
}

export interface Faq {
  q: string;
  a: string;
}

function parseFaq(v: unknown): Faq[] {
  return arr(v, "faq").map((f, i) => {
    const fo = (f ?? {}) as Record<string, unknown>;
    return { q: str(fo.q, `faq[${i}].q`)!, a: str(fo.a, `faq[${i}].a`)! };
  });
}

function parseLinks(v: unknown): { label: string; href: string }[] {
  return arr(v, "internalLinks").map((l, i) => {
    const lo = (l ?? {}) as Record<string, unknown>;
    return { label: str(lo.label, `internalLinks[${i}].label`)!, href: sitePath(lo.href, `internalLinks[${i}].href`) };
  });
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
  if (!isCollection(o.collection)) throw new ContractError("collection", "unsupported collection");

  const slug = str(o.slug, "slug")!;
  if (!isGuideSlug(slug)) throw new ContractError("slug", "must be lowercase kebab-case");
  const path = str(o.path, "path")!;
  if (path !== collectionPath(o.collection, slug)) throw new ContractError("path", "must equal the collection path for the slug");

  for (const k of ["datePublished", "dateModified"] as const) {
    if (!ISO_DATE.test(str(o[k], k)!)) throw new ContractError(k, "expected YYYY-MM-DD");
  }

  const sections = parseSections(o.sections);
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
    ...(o.searchTitle !== undefined && o.searchTitle !== null ? { searchTitle: str(o.searchTitle, "searchTitle")! } : {}),
    description: str(o.description, "description")!,
    category: str(o.category, "category")!,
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
    faq: parseFaq(o.faq),
    internalLinks: parseLinks(o.internalLinks),
  };
}

/**
 * A basic page: an Open Source page, a program page, and later the other
 * standalone pages. The Next.js route decides which paths exist; Drupal
 * supplies the copy for a path.
 */
export interface PublishedPage {
  contractVersion: typeof CONTRACT_VERSION;
  id: string;
  revisionId: string;
  status: "published";
  path: string;
  title: string;
  /** The browser-tab and search-result title, when it differs from the headline. */
  searchTitle?: string;
  description: string;
  eyebrow?: string;
  intro: string[];
  /** Shown beside the headline. */
  image?: Image;
  dateModified: string;
  sections: Section[];
  internalLinks: { label: string; href: string }[];
}

/**
 * An image on the site. Fixture images live in public/_web/img; images
 * from Drupal are served by the website at /_web/media (see that route).
 */
export interface Image {
  src: string;
  alt: string;
  width: number;
  height: number;
}

const IMAGE_SRC = /^\/_web\/(img\/[a-z0-9-]+|media\/[0-9a-f-]{36}\/[A-Za-z0-9._%-]+)\.(webp|png|jpe?g)$/;

function image(v: unknown, where: string): Image {
  const o = (v ?? {}) as Record<string, unknown>;
  const src = str(o.src, `${where}.src`)!;
  if (!IMAGE_SRC.test(src)) throw new ContractError(`${where}.src`, "expected a /_web/img or /_web/media image");
  const size = (k: "width" | "height") => {
    const n = o[k];
    if (typeof n !== "number" || !Number.isInteger(n) || n <= 0 || n > 4000) throw new ContractError(`${where}.${k}`, "expected pixels");
    return n;
  };
  return { src, alt: str(o.alt, `${where}.alt`)!, width: size("width"), height: size("height") };
}

/** A page's public fields, without the CMS bookkeeping. Pages kept in git use this. */
export type PageContent = Omit<PublishedPage, "contractVersion" | "id" | "revisionId" | "status">;

/** Lowercase site paths such as /open-source/programs. */
const PAGE_PATH = /^(\/[a-z0-9]+(?:-[a-z0-9]+)*)+$/;
export const isPagePath = (value: unknown): value is string =>
  typeof value === "string" && value.length <= 120 && PAGE_PATH.test(value);

export function parsePublishedPage(input: unknown): PublishedPage {
  if (!input || typeof input !== "object") throw new ContractError("root", "expected object");
  const o = input as Record<string, unknown>;
  if (o.contractVersion !== CONTRACT_VERSION) throw new ContractError("contractVersion", `expected ${CONTRACT_VERSION}`);
  if (o.status !== "published") throw new ContractError("status", "only published content is accepted");
  if (!isPagePath(o.path)) throw new ContractError("path", "expected a lowercase site path");
  if (!ISO_DATE.test(str(o.dateModified, "dateModified")!)) throw new ContractError("dateModified", "expected YYYY-MM-DD");
  const intro = arr(o.intro, "intro").map((x, i) => str(x, `intro[${i}]`)!);
  if (!intro.length) throw new ContractError("intro", "add an intro paragraph");
  const sections = parseSections(o.sections);
  if (!sections.length) throw new ContractError("sections", "at least one section required");
  return {
    contractVersion: CONTRACT_VERSION,
    id: str(o.id, "id")!,
    revisionId: str(o.revisionId, "revisionId")!,
    status: "published",
    path: o.path,
    title: str(o.title, "title")!,
    ...(o.searchTitle !== undefined && o.searchTitle !== null ? { searchTitle: str(o.searchTitle, "searchTitle")! } : {}),
    description: str(o.description, "description")!,
    ...(o.eyebrow !== undefined && o.eyebrow !== null ? { eyebrow: str(o.eyebrow, "eyebrow")! } : {}),
    intro,
    ...(o.image !== undefined && o.image !== null ? { image: image(o.image, "image") } : {}),
    dateModified: o.dateModified as string,
    sections,
    internalLinks: parseLinks(o.internalLinks),
  };
}

/** One sitemap entry for a published page. */
export interface PageSummary {
  path: string;
  dateModified: string;
}

export function parsePageIndex(input: unknown): PageSummary[] {
  return arr(input, "pages").map((item, i) => {
    const o = (item ?? {}) as Record<string, unknown>;
    if (!isPagePath(o.path)) throw new ContractError(`pages[${i}].path`, "expected a lowercase site path");
    if (!ISO_DATE.test(str(o.dateModified, `pages[${i}].dateModified`)!)) {
      throw new ContractError(`pages[${i}].dateModified`, "expected YYYY-MM-DD");
    }
    return { path: o.path, dateModified: o.dateModified as string };
  });
}

/** One entry on a collection index page. */
export interface ArticleSummary {
  slug: string;
  path: string;
  title: string;
  description: string;
  category: string;
  datePublished: string;
  dateModified: string;
  readingTimeMinutes?: number;
}

export function summarize(c: PublishedContent): ArticleSummary {
  return {
    slug: c.slug,
    path: c.path,
    title: c.title,
    description: c.description,
    category: c.category,
    datePublished: c.datePublished,
    dateModified: c.dateModified,
    ...(c.readingTimeMinutes ? { readingTimeMinutes: c.readingTimeMinutes } : {}),
  };
}

/** Validate an untrusted collection index. Entries must belong to the collection. */
export function parseArticleIndex(input: unknown, collection: Collection): ArticleSummary[] {
  const seen = new Set<string>();
  return arr(input, "index").map((item, i) => {
    const o = (item ?? {}) as Record<string, unknown>;
    const where = `index[${i}]`;
    const slug = str(o.slug, `${where}.slug`)!;
    if (!isGuideSlug(slug)) throw new ContractError(`${where}.slug`, "must be lowercase kebab-case");
    if (seen.has(slug)) throw new ContractError(`${where}.slug`, "duplicate slug");
    seen.add(slug);
    if (o.path !== collectionPath(collection, slug)) {
      throw new ContractError(`${where}.path`, "must equal the collection path for the slug");
    }
    for (const k of ["datePublished", "dateModified"] as const) {
      if (!ISO_DATE.test(str(o[k], `${where}.${k}`)!)) throw new ContractError(`${where}.${k}`, "expected YYYY-MM-DD");
    }
    const rt = o.readingTimeMinutes;
    if (rt !== undefined && (typeof rt !== "number" || !Number.isInteger(rt) || rt <= 0)) {
      throw new ContractError(`${where}.readingTimeMinutes`, "expected positive integer");
    }
    return {
      slug,
      path: o.path as string,
      title: str(o.title, `${where}.title`)!,
      description: str(o.description, `${where}.description`)!,
      category: str(o.category, `${where}.category`)!,
      datePublished: o.datePublished as string,
      dateModified: o.dateModified as string,
      ...(rt !== undefined ? { readingTimeMinutes: rt as number } : {}),
    };
  });
}

/** Newest first, then by slug, so every source orders an index the same way. */
export const byNewest = (a: ArticleSummary, b: ArticleSummary) =>
  b.datePublished.localeCompare(a.datePublished) || a.slug.localeCompare(b.slug);

export interface HomepageContent {
  contractVersion: typeof CONTRACT_VERSION;
  status: "published";
  collection: "homepage";
  title: string;
  /** The browser tab and search result. */
  searchTitle: string;
  description: string;
  /** Read by search engines and screen readers; the first picture stands in for it. */
  headline: string;
  /** Read to screen readers with the illustrations: say they are examples. */
  heroNote: string;
  beta: string;
  betaLink: SiteLink;
  manager: SectionIntro;
  managerSource: WebSource;
  verdicts: SectionIntro;
  openSource: SectionIntro;
  /** "How we improve": always three. */
  steps: { title: string; text: string }[];
  reviewsIntro: SectionIntro;
  /** Our extension's rating on the Chrome Web Store, as shown there. */
  rating: number;
  ratings: number;
  reviews: StoreReview[];
  questions: SectionIntro;
  /** Shown on the page and as FAQPage structured data. */
  faq: Faq[];
  /** "Learn more" links at the end of the page. */
  featuredHeading: string;
  featured: SiteLink[];
}

export interface SiteLink { label: string; href: string }

/** How a homepage section opens: a small label, a heading and sometimes a line under it. */
export interface SectionIntro { label: string; heading: string; text?: string }

/** Where a claim comes from, on another site. */
export interface WebSource { title: string; url: string }

export interface StoreReview { name: string; date: string; stars: number; text: string }

const fields = (v: unknown) => (v ?? {}) as Record<string, unknown>;

function siteLink(v: unknown, where: string): SiteLink {
  const o = fields(v);
  return { label: str(o.label, `${where}.label`)!, href: sitePath(o.href, `${where}.href`) };
}

function webSource(v: unknown, where: string): WebSource {
  const o = fields(v);
  return { title: str(o.title, `${where}.title`)!, url: httpUrl(o.url, `${where}.url`) };
}

function sectionIntro(v: unknown, where: string): SectionIntro {
  const o = fields(v);
  const text = str(o.text, `${where}.text`, { optional: true });
  return { label: str(o.label, `${where}.label`)!, heading: str(o.heading, `${where}.heading`)!, ...(text ? { text } : {}) };
}

/** A number from 1 to `max`. */
function upTo(v: unknown, max: number, where: string, whole = true): number {
  const n = typeof v === "string" && /^\d(\.\d)?$/.test(v) && !whole ? Number(v) : v;
  if (typeof n !== "number" || !(n >= 1 && n <= max) || (whole && !Number.isInteger(n))) {
    throw new ContractError(where, `expected a number from 1 to ${max}`);
  }
  return n;
}

function storeReview(v: unknown, where: string): StoreReview {
  const o = fields(v);
  const date = str(o.date, `${where}.date`)!;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || Number.isNaN(Date.parse(date))) throw new ContractError(`${where}.date`, "expected YYYY-MM-DD");
  return { name: str(o.name, `${where}.name`)!, date, stars: upTo(o.stars, 5, `${where}.stars`), text: str(o.text, `${where}.text`)! };
}

export function parseHomepageContent(input: unknown): HomepageContent {
  if (!input || typeof input !== "object") throw new ContractError("root", "expected object");
  const o = input as Record<string, unknown>;
  if (o.contractVersion !== CONTRACT_VERSION || o.status !== "published" || o.collection !== "homepage") {
    throw new ContractError("homepage", "expected published homepage content");
  }

  const featured = arr(o.featured, "featured").map((item, i) => siteLink(item, `featured[${i}]`));
  if (!featured.length) throw new ContractError("featured", "add at least one link");
  const steps = arr(o.steps, "steps").map((item, i) => {
    const step = fields(item);
    return { title: str(step.title, `steps[${i}].title`)!, text: str(step.text, `steps[${i}].text`)! };
  });
  if (steps.length !== 3) throw new ContractError("steps", "expected three steps");
  const reviews = arr(o.reviews, "reviews").map((item, i) => storeReview(item, `reviews[${i}]`));
  if (!reviews.length) throw new ContractError("reviews", "add at least one review");

  return {
    contractVersion: CONTRACT_VERSION,
    status: o.status,
    collection: o.collection,
    title: str(o.title, "title")!,
    searchTitle: str(o.searchTitle, "searchTitle")!,
    description: str(o.description, "description")!,
    headline: str(o.headline, "headline")!,
    heroNote: str(o.heroNote, "heroNote")!,
    beta: str(o.beta, "beta")!,
    betaLink: siteLink(o.betaLink, "betaLink"),
    manager: sectionIntro(o.manager, "manager"),
    managerSource: webSource(o.managerSource, "managerSource"),
    verdicts: sectionIntro(o.verdicts, "verdicts"),
    openSource: sectionIntro(o.openSource, "openSource"),
    steps,
    reviewsIntro: sectionIntro(o.reviewsIntro, "reviewsIntro"),
    rating: upTo(o.rating, 5, "rating", false),
    ratings: upTo(o.ratings, 1e9, "ratings"),
    reviews,
    questions: sectionIntro(o.questions, "questions"),
    faq: parseFaq(o.faq),
    featuredHeading: str(o.featuredHeading, "featuredHeading")!,
    featured,
  };
}

/**
 * An editor's preview of one saved revision. The content is validated with
 * the same rules as published content, so a preview can never show something
 * the published page could not.
 */
export type Preview =
  | { kind: "article"; path: string; revisionId: string; moderationState: string | null; content: PublishedContent }
  | { kind: "page"; path: string; revisionId: string; moderationState: string | null; content: PublishedPage }
  | { kind: "homepage"; path: "/"; revisionId: string; moderationState: string | null; content: HomepageContent };

export function parsePreview(input: unknown): Preview {
  if (!input || typeof input !== "object") throw new ContractError("preview", "must be an object");
  const o = input as Record<string, unknown>;
  const revisionId = typeof o.revisionId === "string" && /^\d+$/.test(o.revisionId) ? o.revisionId : null;
  if (!revisionId) throw new ContractError("revisionId", "must be a numeric string");
  const moderationState = typeof o.moderationState === "string" ? o.moderationState : null;
  if (o.kind === "article") {
    const content = parsePublishedContent(o.content);
    if (o.path !== content.path) throw new ContractError("path", "does not match the article");
    return { kind: "article", path: content.path, revisionId, moderationState, content };
  }
  if (o.kind === "page") {
    const content = parsePublishedPage(o.content);
    if (o.path !== content.path) throw new ContractError("path", "does not match the page");
    return { kind: "page", path: content.path, revisionId, moderationState, content };
  }
  if (o.kind === "homepage") {
    if (o.path !== "/") throw new ContractError("path", "homepage must be /");
    return { kind: "homepage", path: "/", revisionId, moderationState, content: parseHomepageContent(o.content) };
  }
  throw new ContractError("kind", "must be article, page or homepage");
}
