import type { Dimension } from "./model/decisionTable";

/** Each check's name and the plain question it answers, as the homepage and the report summary word them. */
export const LAYER_TEXT: Record<Dimension, { name: string; question: string }> = {
  security: { name: "Security", question: "What could the code do?" },
  privacy: { name: "Privacy", question: "What can it access?" },
  governance: { name: "Governance", question: "Does it match what the developer says?" },
};
