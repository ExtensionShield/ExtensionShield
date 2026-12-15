import "server-only";
import { createHmac, timingSafeEqual } from "node:crypto";
import { isCollection, isGuideSlug, isPagePath } from "./contract";

const maxBytes = 1024;
const replayWindowSeconds = 300;

async function readBody(request: Request): Promise<Buffer | null> {
  if (!request.body) return null;
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let bytes = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) return Buffer.concat(chunks);
      bytes += value.byteLength;
      if (bytes > maxBytes) {
        await reader.cancel();
        return null;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
}

export async function verifyPublishEvent(request: Request, secret: string) {
  const timestamp = request.headers.get("x-pilot-timestamp") ?? "";
  const signature = request.headers.get("x-pilot-signature") ?? "";
  if (
    !/^\d{10}$/.test(timestamp) || !/^[a-f0-9]{64}$/.test(signature) ||
    Math.abs(Date.now() / 1000 - Number(timestamp)) > replayWindowSeconds
  ) return { status: 401 } as const;

  const body = await readBody(request);
  if (!body) return { status: 400 } as const;
  const expected = createHmac("sha256", secret).update(timestamp + ".").update(body).digest();
  if (!timingSafeEqual(expected, Buffer.from(signature, "hex"))) return { status: 401 } as const;

  let event: unknown;
  try {
    event = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(body));
  } catch {
    return { status: 400 } as const;
  }
  if (
    !event || typeof event !== "object" ||
    !("action" in event) || (event.action !== "publish" && event.action !== "withdraw")
  ) return { status: 400 } as const;

  const keys = Object.keys(event).sort().join(",");
  // Article: {action, collection, slug}; page: {action, collection: "page",
  // path}; homepage: {action, collection: "homepage"}. Anything else is refused.
  if (keys === "action,collection,slug" && "collection" in event && isCollection(event.collection) &&
      "slug" in event && isGuideSlug(event.slug)) {
    return { status: 200, collection: event.collection, slug: event.slug } as const;
  }
  if (keys === "action,collection,path" && "collection" in event && event.collection === "page" &&
      "path" in event && isPagePath(event.path)) {
    return { status: 200, collection: "page", path: event.path } as const;
  }
  if (keys === "action,collection" && "collection" in event && event.collection === "homepage") {
    return { status: 200, collection: "homepage" } as const;
  }
  return { status: 400 } as const;
}
