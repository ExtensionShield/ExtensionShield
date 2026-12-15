import type { PermissionRow } from "./model/evidenceDetails";

const GENERIC_WHY = "Requested browser capability declared by the extension.";
const EVERY_SITE = new Set(["<all_urls>", "*://*/*", "http://*/*", "https://*/*", "*://*/", "http://*/", "https://*/"]);
const SENSITIVITY_RANK = { High: 0, Medium: 1, Low: 2 } as const;

export interface Reach {
  key: string;
  name: string;
  meaning: string | null;
  sensitivity: PermissionRow["risk"];
  code: boolean;
}

/** Permissions in plain words: host patterns become the sites they cover. */
export function plainReach(rows: PermissionRow[]): Reach[] {
  const out = new Map<string, Reach>();
  for (const p of rows) {
    let item: Reach;
    if (p.type === "Host" && EVERY_SITE.has(p.name)) {
      item = { key: "every-site", name: "Every website you open", meaning: "It can read and change the pages you visit, on any site.", sensitivity: "High", code: false };
    } else if (p.type === "Host" && p.name.startsWith("file://")) {
      item = { key: "files", name: "Files opened in Chrome", meaning: "Local files you open in the browser, once you allow it.", sensitivity: p.risk, code: false };
    } else if (p.type === "Host") {
      const host = p.name.replace(/^[^:]+:\/\//, "").replace(/\/.*$/, "").replace(/^\*\./, "");
      item = { key: `host:${host}`, name: `Pages on ${host}`, meaning: null, sensitivity: p.risk, code: false };
    } else {
      item = { key: p.id, name: p.name, meaning: p.why === GENERIC_WHY ? null : p.why, sensitivity: p.risk, code: true };
    }
    const seen = out.get(item.key);
    if (!seen || SENSITIVITY_RANK[item.sensitivity] < SENSITIVITY_RANK[seen.sensitivity]) out.set(item.key, item);
  }
  return [...out.values()].sort((a, b) => SENSITIVITY_RANK[a.sensitivity] - SENSITIVITY_RANK[b.sensitivity]);
}

