import { getPreviewToken } from "@/content/preview";
import { getContentSource } from "@/content/source";

/**
 * Images uploaded in Drupal, at /_web/media/<file id>/<file name>.
 *
 * Drupal keeps them in private storage and hands one out to the website's
 * reader only while a published page uses it, or to an editor's preview of a
 * revision that uses it. Visitors never reach Drupal.
 */
const ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const NAME = /^[A-Za-z0-9._-]{1,120}\.(webp|png|jpe?g)$/;
const TYPES = new Set(["image/webp", "image/png", "image/jpeg"]);

export async function GET(_request: Request, { params }: { params: Promise<{ id: string; name: string }> }) {
  const { id, name } = await params;
  const source = getContentSource();
  if (!ID.test(id) || !NAME.test(name) || !source.getMedia) return new Response(null, { status: 404 });

  const preview = await getPreviewToken();
  const upstream = await source.getMedia(id, name, preview ?? undefined);
  const type = upstream?.headers.get("content-type") ?? "";
  if (!upstream?.body || !TYPES.has(type)) return new Response(null, { status: 404 });
  return new Response(upstream.body, {
    headers: {
      "content-type": type,
      "cache-control": preview ? "private, no-store" : "public, max-age=60, must-revalidate",
      "content-security-policy": "default-src 'none'",
    },
  });
}
