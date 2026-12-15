import { getPreview } from "@/content/preview";
import styles from "./PreviewBanner.module.css";

const STATE_LABEL: Record<string, string> = {
  draft: "Draft",
  review: "In review",
  approved: "Approved",
  published: "Published",
  withdrawn: "Withdrawn",
};

/**
 * Shown only to an editor in preview, on the page being previewed. Says
 * plainly that this is not the live page, and how to leave.
 */
export async function PreviewBanner({ path }: { path: string }) {
  const preview = await getPreview();
  if (!preview || preview.path !== path) return null;
  const state = preview.moderationState ? STATE_LABEL[preview.moderationState] ?? preview.moderationState : null;
  return (
    <div className={styles.banner} role="status">
      <p>
        <strong>Preview</strong> of the last saved version{state ? ` (${state})` : ""}, revision {preview.revisionId}. Visitors still see the published page.
      </p>
      <a href={`/api/preview/exit?path=${encodeURIComponent(path)}`}>Exit preview</a>
    </div>
  );
}
