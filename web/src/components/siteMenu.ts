import type { Trio } from "./PageArt";
import type { IconName } from "./report/Icons";

/**
 * The site's pages by name, once: the header menus, the footer, the Research
 * tabs and the breadcrumbs all read their labels here, so they cannot differ.
 * A page is listed only when it is online.
 */
export type MenuLink = { label: string; note: string; href: string; icon: IconName; signIn?: boolean };
export type MenuGroup = { label: string; links: MenuLink[] };
export type Menu = {
  label: string;
  /** The link shown as the large "Start here" tile on wide screens. */
  start: string;
  /** Icons beside that link's own icon on the tile: what comes before and after it. */
  around: [IconName, IconName];
  groups: MenuGroup[];
  /** Pages that belong here without a link of their own in the menu. */
  also?: string[];
};

export const MENUS: Menu[] = [
  {
    label: "Product",
    start: "/scan",
    around: ["puzzle", "shieldCheck"],
    also: ["/free-extension-scanner"],
    groups: [
      {
        label: "Check",
        links: [
          { label: "Scan an extension", note: "See what it can access before you install", href: "/scan", icon: "scan" },
          { label: "Scan a file", note: "Check a CRX or ZIP file", href: "/scan/upload", icon: "file", signIn: true },
        ],
      },
      {
        label: "For teams",
        links: [{ label: "Governance", note: "Review extensions at work", href: "/extension-governance", icon: "landmark" }],
      },
    ],
  },
  {
    label: "Research",
    start: "/research/methodology",
    around: ["file", "shieldCheck"],
    groups: [
      {
        label: "Results",
        links: [
          { label: "Articles", note: "What our own scans show", href: "/research", icon: "chart" },
          { label: "Case studies", note: "Real extensions, with sources", href: "/research/case-studies", icon: "folder" },
        ],
      },
      {
        label: "Method",
        links: [{ label: "How we decide", note: "How evidence becomes a verdict", href: "/research/methodology", icon: "scale" }],
      },
    ],
  },
  {
    label: "Learn",
    start: "/is-this-chrome-extension-safe",
    around: ["puzzle", "checkCircle"],
    groups: [
      {
        label: "Basics",
        links: [
          { label: "Can I trust it?", note: "What to check before you install", href: "/is-this-chrome-extension-safe", icon: "list" },
          { label: "Permissions", note: "What each one allows", href: "/chrome-extension-permissions", icon: "key" },
          { label: "Extension security", note: "How extensions can be a risk", href: "/extension-security", icon: "shield" },
          { label: "Glossary", note: "Words we use, explained", href: "/glossary", icon: "letter" },
        ],
      },
      {
        label: "Guides",
        links: [{ label: "All guides", note: "Step by step help", href: "/guides", icon: "book" }],
      },
    ],
  },
  {
    label: "Community",
    start: "/contribute",
    around: ["code", "people"],
    also: ["/gsoc"],
    groups: [
      {
        label: "Open source",
        links: [
          { label: "Overview", note: "The project and its code", href: "/open-source", icon: "code" },
          { label: "Contribute", note: "Help out, no coding needed", href: "/contribute", icon: "branch" },
          { label: "Contributors", note: "Who helps, and how to join", href: "/community", icon: "people" },
        ],
      },
      {
        label: "Programs",
        links: [
          { label: "All programs", note: "Programs and events", href: "/open-source/programs", icon: "calendar" },
          { label: "Summer of Code", note: "Project ideas for students", href: "/gsoc/ideas", icon: "bulb" },
          { label: "Challenge", note: "Find and explain the risks", href: "/challenge", icon: "flag" },
        ],
      },
    ],
  },
  {
    label: "About",
    start: "/about",
    around: ["puzzle", "people"],
    also: ["/terms"],
    groups: [
      {
        label: "Company",
        links: [
          { label: "About us", note: "Who we are and why we built it", href: "/about", icon: "shieldCheck" },
          { label: "Careers", note: "Open roles", href: "/careers", icon: "briefcase" },
        ],
      },
      {
        label: "Trust",
        links: [{ label: "Privacy policy", note: "What we keep and why", href: "/privacy-policy", icon: "lock" }],
      },
    ],
  },
];

export const linksOf = (menu: Menu) => menu.groups.flatMap((g) => g.links);

const LABELS = new Map(MENUS.flatMap(linksOf).map((l) => [l.href, l.label]));

/** A page's name in the menus. */
export function pageLabel(href: string): string {
  const label = LABELS.get(href);
  if (!label) throw new Error(`No menu link for ${href}`);
  return label;
}

const under = (path: string, root: string) => path === root || path.startsWith(`${root}/`);

/** The icon for a link on a page: its menu icon, or the one of the page above it. */
export function linkIcon(href: string): IconName | undefined {
  if (href.startsWith("https://github.com/")) return "code";
  if (href.startsWith("https://www.linkedin.com/")) return "people";
  const path = href.replace(/[?#].*$/, "");
  return MENUS.flatMap(linksOf)
    .filter((l) => under(path, l.href))
    .sort((a, b) => b.href.length - a.href.length)[0]?.icon;
}

/** The drawing at a page's top: its own icon between its menu's two. None for pages outside the menus. */
export function pageArt(path: string): Trio | undefined {
  const menu = menuOf(path);
  if (!menu) return undefined;
  const own = linksOf(menu)
    .filter((l) => under(path, l.href))
    .sort((a, b) => b.href.length - a.href.length)[0];
  const icon = own?.icon ?? linksOf(menu).find((l) => l.href === menu.start)!.icon;
  // Never the same icon twice in one drawing.
  const [before, after] = menu.around;
  return [before === icon ? "puzzle" : before, icon, after === icon ? "shieldCheck" : after];
}

/** The menu a page belongs to. None for the homepage and the visitor's own pages. */
export function menuOf(pathname: string): Menu | undefined {
  if (under(pathname, "/scan/history")) return undefined;
  return MENUS.find((m) => [...linksOf(m).map((l) => l.href), ...(m.also ?? [])].some((root) => under(pathname, root)));
}
