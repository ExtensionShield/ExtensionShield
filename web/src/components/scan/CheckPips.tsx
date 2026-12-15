import { COVERAGE_LABEL, LEVEL_LABEL, type Coverage, type Dimension, type Level } from "@/report/model/decisionTable";
import { LAYER_TEXT } from "@/report/layerText";
import s from "./CheckPips.module.css";

/**
 * The three checks as three small marks, coloured by what each found. A check
 * that was only partly analyzed is drawn hollow. The marks carry their meaning
 * as text for screen readers and as a tooltip.
 */
export function CheckPips({ checks, size = "small", decorative = false }: { checks: { dimension: Dimension; level: Level; coverage: Coverage | null }[]; size?: "small" | "large"; decorative?: boolean }) {
  const text = checks
    .map((c) => `${LAYER_TEXT[c.dimension].name}: ${LEVEL_LABEL[c.level]}${c.coverage && c.coverage !== "complete" ? `, ${COVERAGE_LABEL[c.coverage].toLowerCase()}` : ""}`)
    .join(". ");
  return (
    <span className={s.pips} data-size={size} {...(decorative ? { "aria-hidden": true } : { role: "img", "aria-label": text, title: text })}>
      {checks.map((c) => (
        <span key={c.dimension} data-level={c.level} data-partial={c.coverage !== null && c.coverage !== "complete" ? "" : undefined} />
      ))}
    </span>
  );
}
