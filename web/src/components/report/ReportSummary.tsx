import type { ReportLead } from "@/report/model/reportLead";
import { LAYER_TEXT } from "@/report/layerText";
import { plainReach } from "@/report/reach";
import type { ReportPageView } from "@/report/view";
import { NeedsReviewNote } from "./NeedsReviewNote";
import { Rescan } from "./Rescan";
import { Seal } from "./Seal";
import s from "./ReportSummary.module.css";

type Report = Extract<ReportPageView, { kind: "report" }>;
type Tile = ReportLead["tiles"][number];

const TONE: Record<string, string> = { ALLOW: "allow", NEEDS_REVIEW: "review", BLOCK: "block" };

/** What to do next, by the rule that decided. Older reports and missing verdicts get their own line. */
const ADVICE: Record<string, string> = {
  R3: "Don’t add it. If it’s already installed, remove it from chrome://extensions.",
  R4: "Read what the scan found and decide whether it fits what the extension is for. If it doesn’t, or you can’t tell, choose one that asks for less.",
  R5: "Part of its code couldn’t be analyzed, so the scan can’t clear it. Decide from what it could reach, or choose an extension that was analyzed in full.",
  R6: "Nothing in these checks needs your attention. If an update asks for new permissions, scan it again.",
};

const list = (names: string[]) => (names.length > 1 ? `${names.slice(0, -1).join(", ")} and ${names.at(-1)}` : names[0]);

/** The checks that set a Needs review or Block verdict. */
function decidedBy(lead: ReportLead): string | null {
  if (lead.row !== "R3" && lead.row !== "R4") return null;
  const names = lead.tiles.filter((t) => t.deciding && (t.level === "concern" || t.level === "violation")).map((t) => t.title);
  return names.length ? `Decided by ${list(names)}` : null;
}

function Check({ tile }: { tile: Tile }) {
  const text = LAYER_TEXT[tile.dimension];
  const partial = tile.coverage !== null && tile.coverage !== "complete";
  const deciding = tile.deciding && (tile.level === "concern" || tile.level === "violation");
  return (
    <li className={s.check} data-level={tile.level ?? "unknown"}>
      <span className={s.mark} aria-hidden="true" data-partial={partial ? "" : undefined} />
      <p className={s.question}>{text.question}</p>
      <p className={s.checkName}>
        {text.name}
        {deciding && <span className={s.decides}>Decides the verdict</span>}
      </p>
      <div className={s.result}>
        <p className={s.level}>{tile.levelLabel}</p>
        {tile.coverageLabel && <p className={s.coverage} data-partial={partial ? "" : undefined}>{tile.coverageLabel}</p>}
      </div>
      {tile.topFindings.length > 0 && (
        <ul className={s.why}>
          {tile.topFindings.map((f) => <li key={f}>{f}</li>)}
        </ul>
      )}
    </li>
  );
}

/**
 * The report for everyone: the verdict, what the three checks found, what the
 * extension could reach and what to do. Every line comes from the same view as
 * the full report; nothing here is worded from outside the scan.
 */
export function ReportSummary({ r }: { r: Report }) {
  const { lead, headline } = r.verdict;
  const tone = (lead.verdict && TONE[lead.verdict]) || "none";
  const assessed = lead.state === "assessed";
  const reach = plainReach(r.evidenceDetails.permissions);
  const shown = reach.filter((x) => x.sensitivity !== "Low").slice(0, 6);
  const rest = reach.length - shown.length;
  const incomplete = lead.tiles.some((t) => t.coverage !== null && t.coverage !== "complete");
  const advice = !lead.verdict
    ? "There is no verdict for this report."
    : !assessed
      ? "Rescan it before you rely on this verdict."
      : (lead.row && ADVICE[lead.row]) ?? null;
  const decided = decidedBy(lead);

  return (
    <div className={s.summary} data-tone={tone}>
      <div className={s.body}>
        <div className={s.main}>
          <section className={s.verdict} aria-labelledby="summary-verdict">
            <div className={s.verdictTop}>
              <Seal tiles={lead.tiles} tone={tone} verdict={lead.verdict} />
              <div className={s.verdictText}>
                <p className={s.kicker}>Our verdict</p>
                <h2 id="summary-verdict" className={s.word}>{lead.verdictLabel}</h2>
                <p className={s.sentence}>{headline}</p>
                {(decided || lead.scopeNote) && <p className={s.decided}>{decided ?? lead.scopeNote}</p>}
              </div>
            </div>
            <div className={s.verdictFoot}>
              <Rescan id={r.extensionId} outdated={r.outdated} />
            </div>
          </section>
          {r.banners.partial && <p className={s.note}>{r.banners.partial.message}</p>}
          <NeedsReviewNote verdict={lead.verdict} />

          {assessed && (
            <section className={s.block} aria-labelledby="summary-found">
              <div className={s.blockHead}>
                <h2 id="summary-found">What the scan found</h2>
                <p>Three checks, each answering one question about the extension.</p>
              </div>
              <ol className={s.checks}>
                {lead.tiles.map((t) => <Check key={t.dimension} tile={t} />)}
              </ol>
            </section>
          )}

          <section className={s.block} aria-labelledby="summary-reach">
            <div className={s.blockHead}>
              <h2 id="summary-reach">What it could reach</h2>
              <p>What it asks Chrome for. This is access it could use, not proof that it does.</p>
            </div>
            {reach.length === 0 ? (
              <p className={s.quiet}>It asks for no permissions.</p>
            ) : (
              <>
                {shown.length > 0 && (
                  <ul className={s.reach}>
                    {shown.map((x) => (
                      <li key={x.key} data-sensitivity={x.sensitivity}>
                        <span className={s.reachName}>{x.code ? <code>{x.name}</code> : x.name}</span>
                        {x.meaning && <span className={s.reachMeaning}>{x.meaning}</span>}
                        <span className={s.sensitivity}>{x.sensitivity}</span>
                      </li>
                    ))}
                  </ul>
                )}
                {rest > 0 && (
                  <p className={s.quiet}>
                    {shown.length ? `And ${rest} lower-risk ${rest === 1 ? "one" : "ones"}` : `Only lower-risk ${rest === 1 ? "permission" : "permissions"}`}, such as{" "}
                    {reach.filter((x) => !shown.includes(x)).slice(0, 2).map((x, i) => (
                      <span key={x.key}>{i > 0 && " and "}{x.code ? <code>{x.name}</code> : x.name}</span>
                    ))}
                    . <a href="#evidence-technical-details">See them all</a>
                  </p>
                )}
              </>
            )}
          </section>

          {assessed && (
            <section className={s.block} aria-labelledby="summary-gaps">
              <div className={s.blockHead}>
                <h2 id="summary-gaps">How much was analyzed</h2>
              </div>
              <p className={s.quiet}>
                {incomplete
                  ? lead.coverageNote ?? "Part of the package couldn’t be analyzed."
                  : "Every code file in the package was analyzed."}
              </p>
            </section>
          )}
        </div>

        <aside className={s.aside} aria-label="Next steps">
          <section className={s.next} aria-labelledby="summary-next">
            <h2 id="summary-next">What you can do</h2>
            {advice && <p>{advice}</p>}
            <p className={s.actions}>
              <a className={r.outdated ? s.quietButton : "button"} href="#full-report">See the full report</a>
              <a href={`/api/scan/report/${r.extensionId}`} rel="nofollow">Download PDF</a>
              <a href="/scan">Scan another extension</a>
            </p>
          </section>
        </aside>
      </div>
    </div>
  );
}
