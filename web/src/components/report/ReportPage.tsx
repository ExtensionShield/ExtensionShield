import type { KeyFindingView, ReportPageView } from "@/report/view";
import { Dialog } from "./Dialog";
import { EvidenceTechnicalDetails } from "./EvidenceTechnicalDetails";
import { ExtensionIcon } from "./ExtensionIcon";
import { Feedback } from "./Feedback";
import { Icon, LAYER_ICON } from "./Icons";
import { LayerDetails, LayerTitle } from "./LayerDetails";
import { NeedsReviewNote } from "./NeedsReviewNote";
import { Rescan } from "./Rescan";
import { ReportSummary } from "./ReportSummary";
import { ReportViewSwitch } from "./ReportViewSwitch";
import { SidebarCard } from "./SidebarCard";
import s from "./Report.module.css";

type Report = Extract<ReportPageView, { kind: "report" }>;

/** Sections of the report, as the current site's quick navigation lists them. */
const SECTIONS = [
  { id: "overview", label: "Overview" },
  { id: "layers", label: "Security · Privacy · Governance" },
  { id: "key-findings", label: "Key Findings" },
  { id: "evidence-technical-details", label: "Evidence & Technical Details / Coverage" },
];

const TONE: Record<string, string> = { ALLOW: "allow", NEEDS_REVIEW: "review", BLOCK: "block" };

const formatDate = (iso: string) => {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : new Intl.DateTimeFormat("en-US", { month: "short", day: "numeric", year: "numeric", timeZone: "UTC" }).format(d);
};

const host = (url: string) => {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
};

function Crumbs({ name }: { name: string }) {
  return (
    <nav className={s.crumbs} aria-label="Breadcrumb">
      <a href="/">Home</a>
      <Icon name="chevronRight" size={14} />
      <a href="/scan">Scan Results</a>
      <Icon name="chevronRight" size={14} />
      <span aria-current="page">{name}</span>
    </nav>
  );
}

function Facts({ r }: { r: Report }) {
  const { facts } = r;
  const items = [
    facts.users !== null && { label: "Users", value: facts.users.toLocaleString("en-US") },
    facts.rating !== null && { label: "Rating", value: `${facts.rating.toFixed(1)} of 5` },
    facts.version && { label: facts.versionLabel, value: facts.version },
    facts.scannedAt && { label: "Last scanned", value: formatDate(facts.scannedAt), dateTime: facts.scannedAt },
    facts.updated && { label: "Listing updated", value: facts.updated },
  ].filter((x): x is { label: string; value: string; dateTime?: string } => Boolean(x));
  if (!items.length) return null;
  return (
    <dl className={s.facts}>
      {items.map((i) => (
        <div key={i.label}>
          <dt>{i.label}</dt>
          {/* Dates are shown in UTC: the page is rendered on the server. */}
          <dd>{i.dateTime ? <time dateTime={i.dateTime} title={`${i.dateTime.slice(0, 16).replace("T", " ")} UTC`}>{i.value}</time> : i.value}</dd>
        </div>
      ))}
    </dl>
  );
}

function Publisher({ r }: { r: Report }) {
  const pd = r.publisher;
  const links = [
    pd?.website && { key: "website", href: pd.website, label: "Website", external: true },
    pd?.supportEmail && { key: "support", href: `mailto:${pd.supportEmail}`, label: "Support", external: false },
    pd?.privacyPolicy && { key: "privacy", href: pd.privacyPolicy, label: "Privacy", external: true },
    { key: "store", href: r.storeUrl, label: "Web Store", external: true },
  ].filter((x): x is { key: string; href: string; label: string; external: boolean } => Boolean(x));
  return (
    <div className={s.publisher}>
      <span className={s.label}>Publisher</span>
      <ul className={s.chips}>
        {pd && <li><span className={s.chip} title={pd.trader.description}>{pd.trader.label}</span></li>}
        {links.map((l) => (
          <li key={l.key}>
            <a className={s.chip} href={l.href} {...(l.external ? { rel: "noopener noreferrer nofollow", target: "_blank" } : {})}>
              {l.label}
              {l.external && <Icon name="external" size={12} />}
            </a>
          </li>
        ))}
      </ul>
      {pd && (
        <details className={s.publisherInfo}>
          <summary><Icon name="info" size={14} /> About this publisher</summary>
          <dl>
            <div><dt>Trader status</dt><dd>{pd.trader.label}</dd></div>
            {pd.privacyPolicy && (
              <div><dt>Privacy</dt><dd><a href={pd.privacyPolicy} rel="noopener noreferrer nofollow">{host(pd.privacyPolicy)}</a></dd></div>
            )}
          </dl>
          <p>{pd.trader.description}</p>
          <p className={s.muted}>Information from Chrome Web Store disclosures. Not a security guarantee.</p>
        </details>
      )}
    </div>
  );
}

function Verdict({ r }: { r: Report }) {
  const { lead, headline, buildNote, decisionBasis, decisionNotes, evidence } = r.verdict;
  return (
    <section className={s.verdict} data-tone={lead.verdict ? TONE[lead.verdict] : "none"} aria-labelledby="verdict-heading">
      <h2 id="verdict-heading" className={s.label}>Verdict</h2>
      <p className={s.verdictWord}>{lead.verdictLabel}</p>
      <p className={s.headline}>{headline}</p>
      {lead.scopeNote && <p className={s.muted}>{lead.scopeNote}</p>}
      {buildNote && <p className={s.muted}>{buildNote}</p>}
      <NeedsReviewNote verdict={lead.verdict} />

      {(decisionBasis || decisionNotes.length > 0) && (
        <details className={s.disclosure}>
          <summary>Decision details <Icon name="chevronDown" size={16} /></summary>
          {decisionBasis && <p>Decision basis: {decisionBasis}</p>}
          {decisionNotes.length > 0 && <ul>{decisionNotes.map((n) => <li key={n}>{n}</li>)}</ul>}
        </details>
      )}
      {evidence && (
        <details className={s.disclosure}>
          <summary>Evidence behind this verdict <Icon name="chevronDown" size={16} /></summary>
          <ul aria-label="Assessments">{evidence.assessments.map((a) => <li key={a}>{a}</li>)}</ul>
          {evidence.findings.length > 0 && <ul aria-label="Findings">{evidence.findings.map((f) => <li key={f}>{f}</li>)}</ul>}
          {evidence.notes > 0 && <p>{evidence.notes} lower-level {evidence.notes === 1 ? "note" : "notes"} not listed.</p>}
          {evidence.policyVersion && <p className={s.muted}>Policy version <code>{evidence.policyVersion}</code></p>}
        </details>
      )}
    </section>
  );
}

function Finding({ f }: { f: KeyFindingView }) {
  const expandable = Boolean(f.summary || f.details.length);
  const head = (
    <>
      <Icon name="alert" size={16} className={s.findingIcon} />
      <span className={s.findingTitle}>{f.title}</span>
      <span className={s.badge} data-tone={f.tone} title={f.severity}>{f.badge}</span>
      <span className={s.findingMeta}>
        <span>{f.category}</span>
        <span>{f.evidenceLabel}</span>
      </span>
    </>
  );
  return (
    <li className={s.finding} data-tone={f.tone}>
      {expandable ? (
        <details>
          <summary>{head}<Icon name="chevronDown" size={16} className={s.chevron} /></summary>
          <div className={s.findingBody}>
            {f.summary && <p className={s.plain}>{f.summary}</p>}
            {f.details.length > 0 && (
              <dl className={s.evidenceRows}>
                {f.details.map((d) => (
                  <div key={`${d.key}-${d.value.slice(0, 24)}`}>
                    <dt>{d.key}</dt>
                    <dd>{d.snippet ? <pre>{d.value}</pre> : d.value}</dd>
                  </div>
                ))}
              </dl>
            )}
          </div>
        </details>
      ) : (
        <div className={s.findingStatic}>{head}</div>
      )}
      {f.evidence.length > 0 && (
        <Dialog
          trigger={<>View evidence <Icon name="external" size={13} /></>}
          triggerClassName={s.textButton}
          label="Evidence details"
          className={s.dialog}
          title={<div className={s.dialogTitle}><div><h2>Evidence details</h2><p>{f.title}</p></div></div>}
        >
          <ul className={s.evidenceList}>
            {f.evidence.map((e) => (
              <li key={e.id}>
                <p className={s.evidenceHead}><code>{e.id}</code>{e.toolName && <span className={s.tag}>{e.toolName}</span>}</p>
                {e.filePath && (
                  <p className={s.muted}>
                    <code>{e.filePath}</code>
                    {typeof e.lineStart === "number" && (e.lineEnd == null || e.lineEnd === e.lineStart ? ` · Line ${e.lineStart}` : ` · Lines ${e.lineStart}-${e.lineEnd}`)}
                  </p>
                )}
                {e.snippet && <pre>{e.snippet.length > 500 ? `${e.snippet.slice(0, 500)}...` : e.snippet}</pre>}
                {e.timestamp && <p className={s.muted}>{formatDate(e.timestamp)}</p>}
                {e.rawData !== undefined && (
                  <details className={s.raw}>
                    <summary>Raw data</summary>
                    <pre>{JSON.stringify(e.rawData, null, 2)}</pre>
                  </details>
                )}
              </li>
            ))}
          </ul>
        </Dialog>
      )}
    </li>
  );
}

function formatUsers(n: number | null) {
  if (n === null) return null;
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(n % 1_000_000 === 0 ? 0 : 1)}M+ users`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(0)}K+ users`;
  return `${n} users`;
}

/**
 * A scanned extension's report. It opens on a plain summary for everyone; the
 * switch at the top shows the full report: the verdict's details, the three
 * layers, the key findings and the evidence. Both views are in the page, and
 * everything shown comes from buildReportView().
 */
export function ReportPage({ r }: { r: Report }) {
  const { lead } = r.verdict;
  const io = r.issueOverview;
  return (
    <article className={s.page} aria-labelledby="report-title">
      <Crumbs name={r.name} />

      {r.banners.partial && (
        <div className={s.banner} role="note">
          <p>{r.banners.partial.message}</p>
          {r.banners.partial.canRescan && <Rescan id={r.extensionId} mode="partial" className={s.rescan} />}
        </div>
      )}
      {r.banners.outdatedCoverage && (
        <div className={s.banner} role="note">
          <Rescan id={r.extensionId} mode="coverage" className={s.rescan} />
        </div>
      )}

      <header className={s.hero} id="overview">
        <div className={s.identity}>
          <ExtensionIcon src={r.icon} className={s.icon} />
          <div>
            <p className={s.label}>Extension report</p>
            <h1 id="report-title" className={s.title}>{r.name}</h1>
          </div>
        </div>
        <div className={s.headRow}>
          <Facts r={r} />
          <ReportViewSwitch />
        </div>
      </header>

      <div className={s.summaryView} data-report-view="summary">
        <ReportSummary r={r} />
      </div>

      <div className={s.fullView} data-report-view="full" id="full-report">
        <section className={s.extAbout} aria-label="About this extension">
          {r.description && (
            <p className={s.description}>
              {r.description}
              {" "}
              <a href={r.storeUrl} rel="noopener noreferrer nofollow" target="_blank">Web Store</a>
            </p>
          )}
          <Publisher r={r} />
        </section>

        <Verdict r={r} />

        <div className={s.layout}>
          <div className={s.main}>
            <section id="layers" className={s.section} aria-labelledby="layers-heading">
              <h2 id="layers-heading" className={s.sectionTitle}>Security · Privacy · Governance</h2>
              {lead.notice && (
                <div className={s.notice} role="note">
                  <p><strong>Rescan needed.</strong> {lead.notice}</p>
                  {lead.reasons.length > 0 && (
                    <>
                      <p className={s.label}>Reasons recorded with this report</p>
                      <ul>{lead.reasons.map((x) => <li key={x}>{x}</li>)}</ul>
                    </>
                  )}
                </div>
              )}
              {lead.coverageNote && <p className={s.coverageNote} role="note">{lead.coverageNote}</p>}
              {r.layers.length > 0 && (
                <ul className={s.layers}>
                  {r.layers.map((l) => (
                    <li key={l.layer} className={s.layer} data-tone={l.tone}>
                      <Dialog
                        triggerClassName={s.layerButton}
                        label={`${l.title} details`}
                        description={`${l.title} layer details including open issues, cleared checks, not analyzed checks, and supporting evidence.`}
                        className={s.dialog}
                        title={<LayerTitle layer={l} />}
                        trigger={
                          <>
                            <span className={s.layerName}><Icon name={LAYER_ICON[l.layer]} size={16} /> {l.title}</span>
                            <span className={s.level} data-tone={l.tone}>{l.levelLabel}</span>
                            {l.coverageLabel && <span className={s.muted}>{l.coverageLabel}{l.deciding && " · decides the verdict"}</span>}
                            {l.topFindings.length > 0 && <span className={s.layerFindings}>{l.topFindings.join(" · ")}</span>}
                            <span className={s.more}>View details <Icon name="chevronRight" size={14} /></span>
                          </>
                        }
                      >
                        <LayerDetails layer={l} reputationNote={r.reputationNote} />
                      </Dialog>
                    </li>
                  ))}
                </ul>
              )}
            </section>

            <section id="key-findings" className={s.section} aria-labelledby="findings-heading">
              <div className={s.sectionHead}>
                <h2 id="findings-heading" className={s.sectionTitle}>Key Findings</h2>
                <p className={s.muted}>Issues that need your attention</p>
              </div>
              {r.keyFindings.length === 0 ? (
                <p className={s.muted}>No issues were found in this area.</p>
              ) : (
                <ul className={s.findings}>{r.keyFindings.map((f) => <Finding key={f.id} f={f} />)}</ul>
              )}
            </section>

            <EvidenceTechnicalDetails data={r.evidenceDetails} />

            <footer className={s.actions}>
              <a className="button" href={`/api/scan/report/${r.extensionId}`} rel="nofollow">Download PDF report</a>
              <a href="/scan">Scan another extension</a>
              <a href="/research/methodology">How we decide</a>
            </footer>
          </div>

          <aside className={s.sidebar} aria-label="Report summary">
            <SidebarCard title="Issue Overview" className={s.card}>
              <ul className={s.overview}>
                <li data-tone="bad"><span>High</span><span>{io.high}</span></li>
                <li data-tone="warn"><span>Medium</span><span>{io.medium}</span></li>
                <li data-tone="neutral"><span>Low</span><span>{io.low}</span></li>
                <li data-tone="info"><span>Info</span><span>{io.info}</span></li>
              </ul>
              <p className={s.total}><span>Total issues</span><span>{io.total}</span></p>
            </SidebarCard>
            <SidebarCard title="Quick Navigation" className={s.card}>
              <nav aria-label="Report sections">
                <ul className={s.quickNav}>
                  {SECTIONS.map((x) => (
                    <li key={x.id}><a href={`#${x.id}`}><Icon name="list" size={14} /> {x.label}</a></li>
                  ))}
                </ul>
              </nav>
            </SidebarCard>
            {r.similar.length > 0 && (
              <section className={s.card} aria-labelledby="similar-heading">
                <h2 id="similar-heading" className={s.cardTitle}>Similar Extensions <span className={s.tag}>Informational</span></h2>
                <p className={s.muted}>Context only — not used in this verdict.</p>
                <ul className={s.similar}>
                  {r.similar.map((x, i) => (
                    <li key={x.id ?? `${x.name}-${i}`}>
                      {/* eslint-disable-next-line @next/next/no-img-element */}
                      {x.icon ? <img src={x.icon} alt="" width={28} height={28} loading="lazy" /> : <span aria-hidden="true" />}
                      <span>
                        <strong>{x.name}</strong>
                        {(formatUsers(x.users) || x.rating !== null) && (
                          <span className={s.muted}>
                            {[formatUsers(x.users), x.rating !== null ? `★ ${x.rating.toFixed(1)}` : null].filter(Boolean).join(" · ")}
                          </span>
                        )}
                      </span>
                    </li>
                  ))}
                </ul>
              </section>
            )}
          </aside>
        </div>
      </div>

      <Feedback scanId={r.scanId} className={s.feedback} />
    </article>
  );
}

/** A listing the store no longer serves, or a scan that captured nothing. */
export function UnavailableReport({ r }: { r: Extract<ReportPageView, { kind: "unavailable" }> }) {
  return (
    <article className={s.page} aria-labelledby="report-title">
      <Crumbs name={r.name} />
      <section className={s.unavailable}>
        {/* eslint-disable-next-line @next/next/no-img-element */}
        <img src="/_web/img/extension-unavailable.svg" alt="" width={670} height={255} />
        <h1 id="report-title" className={s.title}>Extension not available</h1>
        <p>
          {r.historical
            ? "This Chrome Web Store item is currently unavailable. ExtensionShield has a historical scan for this extension, but the current listing can no longer be verified."
            : "This Chrome Web Store item is currently unavailable. It may have been removed, unpublished, or be temporarily inaccessible."}
        </p>
        <p className={s.actionsCenter}>
          <a className="button" href="/scan">Scan another extension</a>
          <a href={`/scan/results/${r.extensionId}`}>Try again</a>
        </p>
        <p className={s.muted}>
          {r.historical
            ? "No current verdict was generated or changed by this availability check."
            : "No current verdict was generated because the listing and package were unavailable."}
        </p>
        <p className={s.muted}>Extension ID: <code>{r.extensionId}</code></p>
      </section>
    </article>
  );
}
