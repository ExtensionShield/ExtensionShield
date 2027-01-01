import type { Dimension, Level } from "./model/decisionTable";

/** Each check's name and the plain question it answers, as the homepage and the report summary word them. */
export const LAYER_TEXT: Record<Dimension, { name: string; question: string }> = {
  security: { name: "Security", question: "What could the code do?" },
  privacy: { name: "Privacy", question: "What can it access?" },
  governance: { name: "Governance", question: "Does it match what the developer says?" },
};

/** What a level asks of the reader. */
export const LEVEL_WORDS: Record<Level, string> = { violation: "Blocks it", concern: "Needs a human review", note: "Good to know", none: "Nothing found" };

/** What every scan is, and what it leaves out. Said in both views, in the same words. */
export const SCAN_SCOPE = "We read the extension’s files. We don’t run it or watch its network traffic yet.";
