import { NEEDS_REVIEW_NOTE, VERDICTS_HREF } from "@/content/verdict-notice";
import s from "./NeedsReviewNote.module.css";

/** What "Needs review" means, shown beside that verdict and no other. */
export function NeedsReviewNote({ verdict }: { verdict: string | null }) {
  if (verdict !== "NEEDS_REVIEW") return null;
  return (
    <p className={s.note}>
      <strong>{NEEDS_REVIEW_NOTE.lead}</strong> {NEEDS_REVIEW_NOTE.text} <a href={VERDICTS_HREF}>{NEEDS_REVIEW_NOTE.link}</a>
    </p>
  );
}
