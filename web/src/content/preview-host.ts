/** Hosted requests carry the preview hostname set by the trusted edge Worker. */
export function allowsPreview(headers: Headers): boolean {
  const previewHost = process.env.PREVIEW_HOST?.trim();
  if (previewHost) return headers.get("x-es-preview-host") === previewHost;
  return /^(?:localhost|127\.0\.0\.1)(?::\d+)?$/.test(headers.get("host") ?? "");
}
