import type { ReportLead } from "@/report/model/reportLead";
import { LAYER_TEXT, LEVEL_WORDS, SCAN_SCOPE } from "@/report/layerText";
import type { ReportPageView } from "@/report/view";
import { Icon } from "./Icons";
import { InfoTip } from "./InfoTip";
import { NeedsReviewNote } from "./NeedsReviewNote";
import s from "./ReportSummary.module.css";

type Report = Extract<ReportPageView, { kind: "report" }>;
type Tile = ReportLead["tiles"][number];

/** What to do next, by the rule that decided. Older reports and missing verdicts get their own line. */
const ADVICE: Record<string, string> = {
  R3: "Don’t add it. If it’s already installed, remove it from chrome://extensions.",
  R4: "Read what the scan found and decide whether it fits what the extension is for. If it doesn’t, or you can’t tell, choose one that asks for less.",
  R5: "Part of its code couldn’t be analyzed, so the scan can’t clear it. Decide from what it could reach, or choose an extension that was analyzed in full.",
  R6: "Nothing in these checks needs your attention. If an update asks for new permissions, scan it again.",
};

function adviceFor(lead: ReportLead): string | null {
  if (!lead.verdict) return "There is no verdict for this report.";
  if (lead.state !== "assessed") return "Rescan it before you rely on this verdict.";
  return (lead.row && ADVICE[lead.row]) ?? null;
}

function Check({ tile }: { tile: Tile }) {
  const text = LAYER_TEXT[tile.dimension];
  const partial = tile.coverage !== null && tile.coverage !== "complete";
  const flagged = tile.level === "concern" || tile.level === "violation";
  return (
    <li className={s.check} data-level={tile.level ?? "unknown"}>
      <span className={s.mark} aria-hidden="true" data-partial={partial ? "" : undefined} />
      <div className={s.name}>
        <h3>{text.name}</h3>
        <InfoTip about={text.name}>{text.question}</InfoTip>
      </div>
      <div className={s.result}>
        <p className={s.level}>{(tile.level && LEVEL_WORDS[tile.level]) ?? tile.levelLabel}</p>
        {partial && tile.coverageLabel && <p className={s.coverage}>{tile.coverageLabel}</p>}
      </div>
      {flagged && tile.topFindings.length > 0 && (
        <ul className={s.why}>{tile.topFindings.map((f) => <li key={f}>{f}</li>)}</ul>
      )}
    </li>
  );
}

/** The report for everyone: what to do next, what each of the three checks found, and the notes that belong to it. */
export function ReportSummary({ r }: { r: Report }) {
  const { lead } = r.verdict;
  // An older or incomplete result says what to do beside its Rescan button.
  const advice = r.outdated ? null : adviceFor(lead);
  return (
    <div className={s.summary}>
      {advice && (
        <p className={s.tip}>
          <span aria-hidden="true"><Icon name="bulb" size={20} /></span>
          {advice}
        </p>
      )}
      {lead.state === "assessed" && (
        <section aria-labelledby="summary-found">
          <h2 id="summary-found" className={s.title}>What the scan found</h2>
          <ul className={s.checks}>{lead.tiles.map((t) => <Check key={t.dimension} tile={t} />)}</ul>
        </section>
      )}
      <section aria-labelledby="summary-notes">
        <h2 id="summary-notes" className={s.title}>Notes</h2>
        <ul className={s.notes}>
          {r.banners.partial && <li>{r.banners.partial.message}</li>}
          {lead.state === "assessed" && lead.coverageNote && <li>{lead.coverageNote}</li>}
          {lead.scopeNote && <li>{lead.scopeNote}</li>}
          <li><strong>This is a static scan.</strong> {SCAN_SCOPE}</li>
          {lead.verdict === "NEEDS_REVIEW" && <li><NeedsReviewNote verdict={lead.verdict} /></li>}
        </ul>
      </section>
    </div>
  );
}
