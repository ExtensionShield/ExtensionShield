import "server-only";
import { createHmac, timingSafeEqual } from "node:crypto";
import { isGuideSlug } from "./contract";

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
    !event || typeof event !== "object" || Object.keys(event).length !== 2 ||
    !("action" in event) || (event.action !== "publish" && event.action !== "withdraw") ||
    !("slug" in event) || !isGuideSlug(event.slug)
  ) return { status: 400 } as const;

  return { status: 200, slug: event.slug } as const;
}
