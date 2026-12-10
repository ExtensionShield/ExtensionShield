// TEMPORARY — copy + storage key for the site-wide methodology notice modal.
// Centralized here so the text is easy to tweak or remove. Kept in a separate
// module from the component so Fast Refresh stays happy
// (react-refresh/only-export-components).
export const METHODOLOGY_NOTICE = {
  title: "Methodology notice",
  body: "Each verdict is decided by the findings and the coverage: what the scan found, and how much of the extension it could analyze. A verdict covers only the checks performed, so review the findings and coverage below before important decisions.",
  dismissLabel: "I understand",
};

// Bump the version suffix to re-surface the notice after a copy change.
export const METHODOLOGY_NOTICE_STORAGE_KEY = "es_methodology_notice_dismissed_v2";
