import { COVERAGE_LABEL, LEVEL_LABEL, type Coverage, type Dimension, type Level } from "@/report/model/decisionTable";
import { LAYER_TEXT } from "@/report/layerText";
import s from "./CheckPips.module.css";

const MARK: Record<Level, string> = {
  none: "m7 12.4 3.3 3.3L17 9",
  note: "m7 12.4 3.3 3.3L17 9",
  concern: "M12 6.5v6.5M12 17v.1",
  violation: "m8 8 8 8m0-8-8 8",
};

/**
 * The three checks as three small marks, coloured by what each found. A check
 * that was only partly analyzed is drawn hollow. The marks carry their meaning
 * as text for screen readers and as a tooltip.
 */
export function CheckPips({ checks, size = "small", decorative = false }: { checks: { dimension: Dimension; level: Level; coverage: Coverage | null }[]; /** "marks": round, with a tick, "!" or a cross, so they can be told apart without color. */ size?: "small" | "large" | "marks"; decorative?: boolean }) {
  const text = checks
    .map((c) => `${LAYER_TEXT[c.dimension].name}: ${LEVEL_LABEL[c.level]}${c.coverage && c.coverage !== "complete" ? `, ${COVERAGE_LABEL[c.coverage].toLowerCase()}` : ""}`)
    .join(". ");
  return (
    <span className={s.pips} data-size={size} {...(decorative ? { "aria-hidden": true } : { role: "img", "aria-label": text, title: text })}>
      {checks.map((c) => (
        <span key={c.dimension} data-level={c.level} data-partial={c.coverage !== null && c.coverage !== "complete" ? "" : undefined}>
          {size === "marks" && <svg viewBox="0 0 24 24" aria-hidden="true"><path d={MARK[c.level]} /></svg>}
        </span>
      ))}
    </span>
  );
}
