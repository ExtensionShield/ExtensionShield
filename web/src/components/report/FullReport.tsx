import type { ReactNode } from "react";
import { LAYER_TEXT, LEVEL_WORDS, SCAN_SCOPE } from "@/report/layerText";
import type { FindingView } from "@/report/findings";
import type { ReportLead } from "@/report/model/reportLead";
import type { ReportPageView } from "@/report/view";
import { CopyCode } from "./CopyCode";
import { EvidenceSection } from "./EvidenceSection";
import { Icon } from "./Icons";
import { Tabs } from "./Tabs";
import { formatDate } from "./formatDate";
import s from "./FullReport.module.css";

type Report = Extract<ReportPageView, { kind: "report" }>;
type Tile = ReportLead["tiles"][number];

const list = (names: string[]) => (names.length > 1 ? `${names.slice(0, -1).join(", ")} and ${names.at(-1)}` : names[0]);

/** What set the verdict. */
function decidedBy(lead: ReportLead): string | null {
  if (lead.row === "R5") return "What we couldn’t check, not a finding";
  if (lead.row === "R6") return "Nothing found that needs a human review";
  return list(lead.tiles.filter((t) => t.deciding).map((t) => t.title)) ?? null;
}

function Rows({ rows, last }: { rows: ([string, ReactNode] | null)[]; last?: boolean }) {
  return (
    <dl className={s.rows} data-last={last ? "" : undefined}>
      {rows.filter((x): x is [string, ReactNode] => x !== null).map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}
    </dl>
  );
}

/** Under the verdict, beside the facts: what decided it, and the limits of the scan. */
export function DecisionDetails({ r }: { r: Report }) {
  const { lead, buildNote } = r.verdict;
  const assessed = lead.state === "assessed";
  const decided = assessed ? decidedBy(lead) : null;
  return (
    <section className={s.decision} aria-labelledby="decision-heading">
      <h2 id="decision-heading">Decision details</h2>
      <Rows
        rows={[
          decided ? ["Decided by", decided] : null,
          !assessed && lead.verdict ? ["Checks", "This result comes from an older scanner, so they are not shown in full."] : null,
          buildNote ? ["Version", buildNote] : null,
          assessed && lead.coverageNote ? ["Not analyzed", <>{lead.coverageNote} <a href="#evidence-coverage">See what was covered</a></>] : null,
          ["Scan type", `Static scan. ${SCAN_SCOPE}`],
        ]}
      />
    </section>
  );
}

function Section({ id, title, lead, children }: { id: string; title: string; lead?: string; children: ReactNode }) {
  return (
    <section className={s.section} id={id} aria-labelledby={`${id}-heading`}>
      <div className={s.head}>
        <h2 id={`${id}-heading`}>{title}</h2>
        {lead && <p>{lead}</p>}
      </div>
      {children}
    </section>
  );
}

/** What a finding rests on: its facts, the places in the code and what was matched there. */
function Evidence({ f }: { f: FindingView }) {
  return (
    <dl className={s.evidence}>
      {f.facts.length > 0 && <div><dt>What we saw</dt><dd>{f.facts.map((x) => <p key={x}>{x}</p>)}</dd></div>}
      {f.joins.length > 0 && <div><dt>Rests on</dt><dd>{f.joins.join(", ")}</dd></div>}
      {f.places.length > 0 && (
        <div>
          <dt>Where</dt>
          <dd><ul className={s.places}>{f.places.map((p) => <li key={`${p.file}:${p.line}`}><code>{p.file}</code>{p.line !== null && ` line ${p.line}`}</li>)}</ul></dd>
        </div>
      )}
      {f.matches.length > 0 && <div><dt>On these lines</dt><dd>{f.matches.join(", ")}</dd></div>}
      {/* A finding without a place shows its kind of evidence in its row. */}
      {f.basis && f.places.length > 0 && <div><dt>Kind of evidence</dt><dd>{f.basis}</dd></div>}
    </dl>
  );
}

const where = (f: FindingView) => f.places.map((p) => (p.line === null ? p.file : `${p.file}:${p.line}`));

function FindingRow({ f }: { f: FindingView }) {
  const [first, ...rest] = where(f);
  return (
    <li>
      <details className={s.finding}>
        <summary>
          <span className={s.findingTitle}>{f.title}</span>
          <span className={s.meta}>{first ? <code>{first}{rest.length > 0 && ` +${rest.length}`}</code> : f.basis}</span>
          <Icon name="chevronDown" size={17} className={s.chevron} />
        </summary>
        <Evidence f={f} />
      </details>
    </li>
  );
}

/** One of the three checks, as the tab that opens its findings. */
function CheckTab({ t }: { t: Tile }) {
  const partial = t.coverage !== null && t.coverage !== "complete";
  return (
    <span className={s.check} data-level={t.level ?? "unknown"}>
      <span className={s.checkName}>{LAYER_TEXT[t.dimension].name}</span>
      <span className={s.level}><span className={s.mark} data-partial={partial ? "" : undefined} aria-hidden="true" />{(t.level && LEVEL_WORDS[t.level]) ?? t.levelLabel}</span>
      {t.coverageLabel && <span className={s.coverage}>{t.coverageLabel}</span>}
    </span>
  );
}

function CheckFindings({ findings }: { findings: FindingView[] }) {
  const main = findings.filter((f) => f.level !== "note");
  const notes = findings.filter((f) => f.level === "note");
  if (!findings.length) return <p className={s.quiet}>Nothing was found in the files this check could read.</p>;
  return (
    <>
      {main.length > 0 ? (
        <>
          <h3>Key findings</h3>
          <ul className={s.findings}>{main.map((f) => <FindingRow key={f.id} f={f} />)}</ul>
        </>
      ) : <p className={s.quiet}>Nothing here needs a human review.</p>}
      {notes.length > 0 && (
        <details className={s.notes}>
          <summary><span>Also noted <small>Smaller things that didn’t set the verdict.</small></span><Icon name="chevronDown" size={17} className={s.chevron} /></summary>
          <ul className={s.findings}>{notes.map((f) => <FindingRow key={f.id} f={f} />)}</ul>
        </details>
      )}
    </>
  );
}

function Checks({ r }: { r: Report }) {
  const { tiles } = r.verdict.lead;
  // Opens on the first check that set the verdict.
  const deciding = tiles.findIndex((t) => t.deciding && (t.level === "concern" || t.level === "violation"));
  return (
    <Section id="key-findings" title="What the scan found" lead="Choose a check to see its findings. A code pattern shows what the code could do. It doesn’t prove that it does it.">
      <div className={s.checks}>
        <Tabs
          id="check" label="Security, privacy and governance" initial={Math.max(deciding, 0)}
          classNames={{ list: s.checkTabs, tab: s.checkTab, panel: s.checkPanel }}
          tabs={tiles.map((t) => ({ key: t.dimension, label: <CheckTab t={t} /> }))}
          panels={tiles.map((t) => <CheckFindings key={t.dimension} findings={r.findings.filter((f) => f.dimension === t.dimension)} />)}
        />
      </div>
    </Section>
  );
}

function OlderReasons({ reasons }: { reasons: string[] }) {
  if (!reasons.length) return null;
  return (
    <Section id="key-findings" title="Reasons recorded with this report" lead="Scan it again for the findings in full.">
      <ul className={s.plainList}>{reasons.map((x) => <li key={x}>{x}</li>)}</ul>
    </Section>
  );
}

const host = (url: string) => {
  try {
    return new URL(url).host.replace(/^www\./, "");
  } catch {
    return url;
  }
};

const Out = ({ href, children }: { href: string; children: ReactNode }) => (
  <a href={href} rel="noopener noreferrer nofollow" target="_blank">{children} <Icon name="external" size={13} /></a>
);

/** The whole report, under the verdict and the facts, across the whole page. */
export function FullReport({ r }: { r: Report }) {
  const { publisher: pd, record } = r;
  const assessed = r.verdict.lead.state === "assessed";
  const listingRead = record.listingReadAt && formatDate(record.listingReadAt);
  const scanned = r.facts.scannedAt && formatDate(r.facts.scannedAt);
  return (
    <div className={s.full}>
      {assessed ? <Checks r={r} /> : <OlderReasons reasons={r.verdict.lead.reasons} />}
      <EvidenceSection e={r.evidence} current={assessed} />

      <Section id="details" title="More details">
        <Rows
          last
          rows={[
            r.description ? ["Store description", r.description] : null,
            pd?.website || pd?.supportEmail
              ? ["Developer", (
                  <span key="d" className={s.links}>
                    {pd.website && <Out href={pd.website}>{host(pd.website)}</Out>}
                    {pd.supportEmail && <a href={`mailto:${pd.supportEmail}`}>{pd.supportEmail}</a>}
                  </span>
                )]
              : null,
            pd ? ["Privacy policy", pd.privacyPolicy ? <Out key="p" href={pd.privacyPolicy}>{host(pd.privacyPolicy)}</Out> : "No link on the listing"] : null,
            pd ? ["Trader status", <>{pd.trader.label}<small>{pd.trader.description}</small></>] : null,
            // Mostly the day of the scan, which the facts above already show.
            listingRead && listingRead !== scanned ? ["Store listing read", listingRead] : null,
            record.listedAt ? ["Still in the store", `Checked on ${formatDate(record.listedAt)}`] : null,
            record.rules ? ["Rules version", record.rules] : null,
            ["Extension ID", <CopyCode key="i" value={r.extensionId} name="extension ID" />],
            record.fingerprint ? ["Package SHA-256", <CopyCode key="f" value={record.fingerprint} name="package SHA-256" />] : null,
          ]}
        />
      </Section>
    </div>
  );
}
