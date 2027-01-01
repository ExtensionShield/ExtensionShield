import type { Collection } from "@/content/contract";
import type { Trio } from "../PageArt";

/** Each article's drawing, by slug. A new article gets its collection's until it has its own. */
const ART: Record<string, Trio> = {
  "chrome-extension-risk-patterns-2026": ["puzzle", "key", "chart"],
  "chrome-web-store-ratings-do-not-prove-extension-safety": ["store", "thumbUp", "help"],
  "audit-crx-zip-before-release": ["file", "search", "checkCircle"],
  "browser-extension-supply-chain-attacks": ["code", "network", "puzzle"],
  "can-chrome-extensions-steal-data": ["puzzle", "key", "lock"],
  "chrome-extension-allowlist-policy": ["puzzle", "list", "landmark"],
  "manifest-v3-extension-security": ["file", "code", "shield"],
  honey: ["store", "briefcase", "help"],
  "fake-ad-blockers": ["puzzle", "shield", "alert"],
};

const COLLECTION_ART: Record<Collection, Trio> = {
  guide: ["puzzle", "book", "checkCircle"],
  research: ["puzzle", "chart", "search"],
  "case-study": ["puzzle", "folder", "search"],
};

export const articleArt = (collection: Collection, slug: string): Trio => ART[slug] ?? COLLECTION_ART[collection];
