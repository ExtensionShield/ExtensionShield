import {
  EVIDENCE_TABS,
  codeEmptyMessage,
  severityTone,
  type EvidenceDetails,
  type Tone,
} from "@/report/model/evidenceDetails";
import { Icon, type IconName } from "./Icons";
import { Tabs } from "./Tabs";
import s from "./EvidenceTechnicalDetails.module.css";

/**
 * "Evidence & Technical Details": the same structure, tabs, counts, columns,
 * badges and order as the current site, in this site's tokens.
 */
const TAB_ICON: Record<(typeof EVIDENCE_TABS)[number]["key"], IconName> = {
  permissions: "shieldCheck",
  manifest: "file",
  code: "code",
  network: "network",
  governance: "scroll",
  coverage: "sliders",
};

const ANALYZER_ICON: Record<string, IconName> = { sast: "code", network: "network", listing: "store", chromestats: "chart" };

const formatDate = (value: unknown) => {
  const iso = typeof value === "string" ? value : null;
  if (!iso) return "—";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "—" : new Intl.DateTimeFormat("en-US", { month: "short", day: "numeric", year: "numeric", timeZone: "UTC" }).format(d);
};

function Pill({ tone, children }: { tone: Tone; children: React.ReactNode }) {
  return <span className={s.pill} data-tone={tone}>{children}</span>;
}

function Empty({ children }: { children: React.ReactNode }) {
  return (
    <p className={s.empty}>
      <Icon name="checkCircle" size={16} />
      <span>{children}</span>
    </p>
  );
}

function Head({ cells }: { cells: string[] }) {
  return (
    <div className={`${s.row} ${s.rowHead}`} role="row">
      {cells.map((c) => <span role="columnheader" key={c}>{c}</span>)}
    </div>
  );
}

export function EvidenceTechnicalDetails({ data }: { data: EvidenceDetails }) {
  const panels = [
    data.permissions.length ? (
      <div className={`${s.table} ${s.permissions}`} role="table" aria-label="Declared permissions">
        <Head cells={["Permission", "Type", "Sensitivity", "Why it matters", "Source"]} />
        {data.permissions.map((row) => (
          <div className={s.row} role="row" key={row.id}>
            <span role="cell" className={s.strong}>{row.name}</span>
            <span role="cell">{row.type}</span>
            <span role="cell"><Pill tone={severityTone(row.risk)}>{row.risk}</Pill></span>
            <span role="cell">{row.why}</span>
            <span role="cell" className={s.muted}>{row.source}</span>
          </div>
        ))}
      </div>
    ) : <Empty>No permissions were included in the normalized report.</Empty>,

    data.manifest.length ? (
      <div className={s.keyList}>
        {data.manifest.map((row) => (
          <div className={s.keyRow} key={row.id}>
            <span className={s.key}>{row.label}</span>
            <span className={s.value}>{row.value}</span>
            {/* The current site renders these as neutral badges; Missing stands out. */}
            <Pill tone={row.status === "Missing" ? "warn" : "neutral"}>{row.status}</Pill>
          </div>
        ))}
      </div>
    ) : <Empty>No manifest details were included in the scan payload.</Empty>,

    data.code.length ? (
      <div className={s.list}>
        {data.code.map((row) => (
          <article className={s.item} key={row.id}>
            <div className={s.itemHead}>
              <span className={s.strong}>{row.rule}</span>
              <Pill tone={severityTone(row.severity)}>{row.severity}</Pill>
            </div>
            <div className={s.meta}>
              <span>{row.file}</span>
              {row.line && <span>Line {row.line}{row.endLine && row.endLine > row.line ? `-${row.endLine}` : ""}</span>}
            </div>
            {row.snippet && <pre className={s.snippet}>{row.snippet}</pre>}
          </article>
        ))}
      </div>
    ) : <Empty>{codeEmptyMessage(data.codeStatus)}</Empty>,

    data.network.length ? (
      <div className={`${s.table} ${s.network}`} role="table" aria-label="Network evidence">
        <Head cells={["Target", "Type", "Status", "Evidence"]} />
        {data.network.map((row) => (
          <div className={s.row} role="row" key={row.id}>
            <span role="cell" className={s.strong}>{row.target}</span>
            <span role="cell">{row.kind}</span>
            <span role="cell"><Pill tone={row.status === "Observed" ? "warn" : "neutral"}>{row.status}</Pill></span>
            <span role="cell" className={s.muted}>{row.evidence || "No detail provided"}</span>
          </div>
        ))}
      </div>
    ) : <Empty>No network domains, URLs, or host-permission capabilities were included.</Empty>,

    data.governance.length ? (
      <div className={s.list}>
        {data.governance.map((row) => (
          <article className={s.item} key={row.id}>
            <div className={s.itemHead}>
              <span className={s.strong}>{row.rulepack} · {row.ruleId}</span>
              <Pill tone={severityTone(row.verdict)}>{row.verdict}</Pill>
            </div>
            {row.reason && <p className={s.copy}>{row.reason}</p>}
            {row.action && <div className={s.meta}><span>Action</span><span>{row.action}</span></div>}
          </article>
        ))}
      </div>
    ) : <Empty>No governance rule results were included in the scan payload.</Empty>,

    data.coverage.length ? (
      <div className={`${s.table} ${s.coverage}`} role="table" aria-label="Analyzer coverage details">
        <Head cells={["Analyzer", "Coverage", "Status", "Last updated"]} />
        {data.coverage.map((row) => (
          <div className={s.row} role="row" key={row.key}>
            <span role="cell" className={s.analyzer}>
              <Icon name={ANALYZER_ICON[row.key] ?? "code"} size={16} />
              <span>
                <span className={s.strong}>{row.label}</span>
                <span className={s.checks}>{row.whatItChecks}</span>
              </span>
            </span>
            <span role="cell"><Pill tone={row.tone}>{row.coverageLabel}</Pill></span>
            <span role="cell" className={s.status}>{row.statusText}</span>
            <span role="cell" className={s.muted}>{formatDate(row.lastUpdated)}</span>
          </div>
        ))}
      </div>
    ) : <Empty>No analyzer coverage rows were available.</Empty>,
  ];

  return (
    <section className={s.root} id="evidence-technical-details" aria-labelledby="etd-heading">
      <div className={s.head}>
        <h2 id="etd-heading" className={s.title}>Evidence &amp; Technical Details</h2>
        <p className={s.sub}>Scan inputs and analyzer outputs used to support the report.</p>
      </div>
      <Tabs
        label="Evidence detail groups"
        classNames={{ list: s.tabs, tab: s.tab, panel: s.panel }}
        tabs={EVIDENCE_TABS.map(({ key, label }) => ({
          key,
          label: (
            <>
              <Icon name={TAB_ICON[key]} size={14} />
              <span>{label}</span>
              <span className={s.count}>{data.counts[key]}</span>
            </>
          ),
        }))}
        panels={panels}
      />
    </section>
  );
}
