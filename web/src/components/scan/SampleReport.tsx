import type { CSSProperties } from "react";
import { Face } from "@/components/home/Face";
import { LAYER_TEXT } from "@/report/layerText";
import type { Dimension } from "@/report/model/decisionTable";
import { CheckPips } from "./CheckPips";
import { ScanCorners } from "./ScanFrame";
import { VerdictLabel } from "./VerdictLabel";
import s from "./SampleReport.module.css";

const CHECKS: Dimension[] = ["security", "privacy", "governance"];

/**
 * What a scan gives you: a card like the recent scans, for a made-up
 * extension, filled in once, check by check. A picture only, so it is hidden
 * from screen readers.
 */
export function SampleReport() {
  return (
    <div className={s.card} aria-hidden="true">
      <p className={s.top}>
        <Face name="Tab manager" className={s.icon} />
        <span className={s.name}>Tab manager</span>
        <span className={s.verdict}><VerdictLabel verdict="ALLOW" label="Allowed" /></span>
      </p>
      <ul className={s.checks}>
        {CHECKS.map((dimension, i) => (
          <li key={dimension} style={{ "--i": i } as CSSProperties}>
            <span>{LAYER_TEXT[dimension].name}</span>
            <span className={s.mark}><CheckPips checks={[{ dimension, level: "none", coverage: "complete" }]} size="marks" decorative /></span>
          </li>
        ))}
      </ul>
      <ScanCorners />
    </div>
  );
}
