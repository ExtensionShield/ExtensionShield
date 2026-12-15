import "server-only";
import { cookies, draftMode, headers } from "next/headers";
import { cache } from "react";
import type { Preview } from "./contract";
import { verifyPreviewToken } from "./preview-token";
import { allowsPreview } from "./preview-host";
import { getContentSource } from "./source";

/** Holds the signed token while an editor previews. httpOnly, expires with it. */
export const PREVIEW_COOKIE = "es_preview";

export const getPreviewToken = cache(async (): Promise<string | null> => {
  if (!(await draftMode()).isEnabled || !allowsPreview(await headers())) return null;
  const token = (await cookies()).get(PREVIEW_COOKIE)?.value;
  return token && verifyPreviewToken(token, process.env.DRUPAL_PREVIEW_SECRET) ? token : null;
});

/**
 * The revision an editor is previewing, or null for everyone else.
 *
 * Needs both Next.js draft mode (its bypass cookie is set only by
 * /api/preview after a valid token) and an unexpired signed token. Without
 * them, pages show published content only.
 */
export const getPreview = cache(async (): Promise<Preview | null> => {
  const token = await getPreviewToken();
  if (!token) return null;
  const source = getContentSource();
  return source.getPreview ? source.getPreview(token) : null;
});

/** The preview for this exact public path, if the editor is previewing it. */
export async function previewFor<K extends Preview["kind"]>(kind: K, path: string): Promise<Extract<Preview, { kind: K }> | null> {
  const preview = await getPreview();
  return preview && preview.kind === kind && preview.path === path ? (preview as Extract<Preview, { kind: K }>) : null;
}
