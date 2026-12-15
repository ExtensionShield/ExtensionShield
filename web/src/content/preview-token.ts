import { createHmac, timingSafeEqual } from "node:crypto";

/**
 * Tokens for an editor's "Preview on website", minted by Drupal
 * (drupal/extension_shield_pilot/src/PreviewToken.php):
 *   base64url(JSON {"nid","vid","exp"}) . "." . base64url(HMAC-SHA256)
 * Valid for ten minutes. Next.js checks the signature and expiry before it
 * asks Drupal for the revision, and Drupal checks it again.
 */
const PREVIEW_TTL_SECONDS = 600;

type PreviewClaims = { nid: number; vid: number; exp: number };

const b64url = (buf: Buffer) => buf.toString("base64url");

export function signPreviewToken(claims: PreviewClaims, secret: string): string {
  const body = b64url(Buffer.from(JSON.stringify(claims)));
  return `${body}.${b64url(createHmac("sha256", secret).update(body).digest())}`;
}

export function verifyPreviewToken(token: string, secret: string | undefined, now = Math.floor(Date.now() / 1000)): PreviewClaims | null {
  if (!secret || secret.length < 32 || token.length > 512) return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [body, mac] = parts as [string, string];
  const expected = createHmac("sha256", secret).update(body).digest();
  let given: Buffer;
  try {
    given = Buffer.from(mac, "base64url");
  } catch {
    return null;
  }
  if (given.length !== expected.length || !timingSafeEqual(given, expected)) return null;
  let data: unknown;
  try {
    data = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
  } catch {
    return null;
  }
  const c = data as Partial<PreviewClaims>;
  if (!Number.isInteger(c.nid) || !Number.isInteger(c.vid) || !Number.isInteger(c.exp)) return null;
  if (c.exp! < now || c.exp! > now + PREVIEW_TTL_SECONDS + 60) return null;
  return { nid: c.nid!, vid: c.vid!, exp: c.exp! };
}
