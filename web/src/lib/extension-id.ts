/**
 * Chrome extension IDs are 32 letters from a to p. The Web Store serves them at
 * chromewebstore.google.com/detail/<name>/<id> and, on older links,
 * chrome.google.com/webstore/detail/<name>/<id>.
 */
const ID = /^[a-p]{32}$/;
const STORE_HOSTS = new Set(["chromewebstore.google.com", "chrome.google.com"]);

/** Returns the extension ID, `null` for an empty field, or `undefined` if invalid. */
export function extensionIdFrom(raw: string): string | null | undefined {
  const value = raw.trim();
  if (!value) return null;
  if (ID.test(value)) return value;
  let url: URL;
  try {
    url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(value) ? value : `https://${value}`);
  } catch {
    return undefined;
  }
  const host = url.hostname.toLowerCase();
  if (!STORE_HOSTS.has(host)) return undefined;
  const prefix = host === "chrome.google.com" ? "/webstore" : "";
  const match = url.pathname.match(/^(\/webstore)?\/detail\/(?:[^/]+\/)?([a-p]{32})\/?$/);
  return match && (match[1] ?? "") === prefix ? match[2] : undefined;
}
