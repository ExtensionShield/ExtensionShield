import type { ReportLead } from "@/report/model/reportLead";
import type { Verdict } from "@/report/model/decisionTable";
import s from "./Seal.module.css";

type Tile = ReportLead["tiles"][number];

const R = 52;
const C = 60;
const GAP = 14;

/** An arc of the ring, clockwise from `from` to `to` degrees (0 is the top). */
function arc(from: number, to: number) {
  const point = (deg: number) => {
    const rad = ((deg - 90) * Math.PI) / 180;
    return `${(C + R * Math.cos(rad)).toFixed(2)} ${(C + R * Math.sin(rad)).toFixed(2)}`;
  };
  return `M ${point(from)} A ${R} ${R} 0 0 1 ${point(to)}`;
}

const MARK: Record<Verdict, string> = {
  ALLOW: "M49 61.5 l7.5 7.5 l15 -16",
  NEEDS_REVIEW: "M60 48 v13.5 M60 70.5 v0.5",
  BLOCK: "M51.5 52 l17 17 M68.5 52 l-17 17",
};

/**
 * The verdict as a seal: a shield inside a ring of three arcs, one per check,
 * coloured by what that check found. A partly analyzed check is dashed. The
 * arcs draw in one after another, then the mark. Decorative: the verdict and
 * the checks are written out beside it.
 */
export function Seal({ tiles, tone, verdict }: { tiles: Tile[]; tone: string; verdict: Verdict | null }) {
  const span = 360 / 3;
  return (
    <svg className={s.seal} data-tone={tone} viewBox="0 0 120 120" aria-hidden="true" focusable="false">
      <circle className={s.track} cx={C} cy={C} r={R} />
      {(tiles.length === 3 ? tiles : [null, null, null]).map((t, i) => (
        <path
          key={t?.dimension ?? i}
          className={s.arc}
          d={arc(i * span + GAP / 2, (i + 1) * span - GAP / 2)}
          pathLength={1}
          data-level={t?.level ?? "unknown"}
          data-partial={t && t.coverage !== null && t.coverage !== "complete" ? "" : undefined}
          style={{ ["--i" as string]: i }}
        />
      ))}
      <path className={s.shield} d="M60 31 L83 39.5 V57 C83 73 73.5 84 60 89.5 C46.5 84 37 73 37 57 V39.5 Z" />
      {verdict && <path className={s.mark} d={MARK[verdict]} pathLength={1} />}
    </svg>
  );
}
