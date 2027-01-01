import type { ReportPageView } from "@/report/view";
import { Rescan } from "./Rescan";
import { Seal } from "./Seal";
import s from "./VerdictCard.module.css";

type Report = Extract<ReportPageView, { kind: "report" }>;

const TONE: Record<string, string> = { ALLOW: "allow", NEEDS_REVIEW: "review", BLOCK: "block" };

/** The answer, above both views: the seal on the left, the verdict and one sentence on the right. */
export function VerdictCard({ r }: { r: Report }) {
  const { lead, headline } = r.verdict;
  const tone = (lead.verdict && TONE[lead.verdict]) || "none";
  return (
    <section className={s.verdict} data-tone={tone} aria-labelledby="summary-verdict">
      <div className={s.seal}><Seal tiles={lead.tiles} tone={tone} verdict={lead.verdict} /></div>
      <div className={s.text}>
        <h2 id="summary-verdict" className={s.word}>{lead.verdictLabel}</h2>
        <p className={s.sentence}>{headline}</p>
      </div>
      {r.outdated && <div className={s.foot}><Rescan id={r.extensionId} outdated={r.outdated} /></div>}
    </section>
  );
}
