import type { ReactNode } from "react";
import { NOT_DECLARED, type CodeRow, type CoverageRow, type EvidenceDetails } from "@/report/model/evidenceDetails";
import { Icon } from "./Icons";
import { Tabs } from "./Tabs";
import s from "./EvidenceSection.module.css";

/** Grey unless the scan itself flagged, missed or did not run something. */
const TONE: Record<string, "review" | "block" | "good"> = {
  "Broad access": "review",
  Sensitive: "review",
  "Blocks it": "block",
  "Needs a human review": "review",
  Complete: "good",
  Read: "good",
  Partial: "review",
  "Not read": "review",
  "Not run": "review",
  "Did not finish": "review",
};

const Pill = ({ children }: { children: string }) => <span className={s.pill} data-tone={TONE[children]}>{children}</span>;
const Empty = ({ children }: { children: ReactNode }) => <p className={s.empty}><Icon name="info" size={16} /> {children}</p>;

const NONE = "–";

/** A table on a computer; on a phone each row stacks, with its column names and without its empty cells. */
function Table({ label, kind, head, rows }: { label: string; kind: string; head: string[]; rows: { id: string; cells: ReactNode[] }[] }) {
  return (
    <table className={s.table} data-kind={kind} aria-label={label}>
      <thead><tr>{head.map((h) => <th key={h} scope="col">{h}</th>)}</tr></thead>
      <tbody>{rows.map((r) => <tr key={r.id}>{r.cells.map((c, i) => <td key={head[i]} data-label={head[i]} data-empty={c === NONE ? "" : undefined}>{c}</td>)}</tr>)}</tbody>
    </table>
  );
}

const Lines = ({ n }: { n: number[] }) => (n.length ? <> {n.length > 1 ? "lines" : "line"} <span className={s.number}>{n.join(", ")}</span></> : null);
const Files = ({ files }: { files: CodeRow["files"] }) => (
  <ul className={s.files}>{files.map((f) => <li key={f.name}><code>{f.name}</code><Lines n={f.lines} /></li>)}</ul>
);

const Covered = ({ c }: { c: CoverageRow }) => (
  <>
    {c.detail}
    {c.files.length > 0 && <ul className={s.skipped}>{c.files.map((f) => <li key={f.name}><code>{f.name}</code> {f.reason}</li>)}</ul>}
  </>
);

/** What the scan read and what each part of it recorded, in six tabs. */
export function EvidenceSection({ e, current }: { e: EvidenceDetails; current: boolean }) {
  const code = e.coverage.find((c) => c.id === "code");
  const declared = e.manifest.filter((m) => m.value !== NOT_DECLARED);
  const missing = e.manifest.filter((m) => m.value === NOT_DECLARED).map((m) => m.label);
  const older = "This report comes from an older scanner. Rescan it to see this part.";
  const tabs = [
    {
      key: "permissions", label: "Permissions", count: e.permissions.length,
      panel: e.permissions.length ? (
        <>
          <p className={s.intro}>From manifest.json. Access it could use, not proof that it does.</p>
          <Table
            label="Permissions" kind="permissions" head={["Permission", "What it allows", "Type", "Scanner’s mark"]}
            rows={e.permissions.map((p) => ({ id: p.id, cells: [<code key="n">{p.name}</code>, p.why ?? NONE, p.when === "Optional" ? `${p.type}, optional` : p.type, p.mark ? <Pill key="m">{p.mark}</Pill> : NONE] }))}
          />
        </>
      ) : <Empty>{e.manifest.length ? "It asks for no permissions." : "This report holds no manifest."}</Empty>,
    },
    {
      key: "manifest", label: "Manifest", count: declared.length,
      panel: e.manifest.length ? (
        <>
          <p className={s.intro}>The file where an extension describes itself to Chrome.</p>
          <dl className={s.keys}>
            {declared.map((m) => <div key={m.id}><dt>{m.label}</dt><dd><code>{m.value}</code></dd></div>)}
            {missing.length > 0 && <div><dt>Not declared</dt><dd>{missing.join(", ")}</dd></div>}
          </dl>
        </>
      ) : <Empty>This report holds no manifest.</Empty>,
    },
    {
      key: "code", label: "Code", count: current ? e.code.reduce((n, c) => n + c.matches, 0) : null,
      panel: e.code.length ? (
        <>
          <p className={s.intro}>Every place where a known code pattern was matched. A match is not a verdict.</p>
          <ul className={s.list}>
            {e.code.map((c) => (
              <li key={c.id}>
                <div><h3>{c.title}</h3><Pill>{c.matches === 1 ? "1 match" : `${c.matches} matches`}</Pill></div>
                {c.text && <p>{c.text}</p>}
                <Files files={c.files} />
              </li>
            ))}
          </ul>
        </>
      ) : <Empty>{!current ? older : code?.status === "Complete" ? "No known code pattern was matched." : "No match is recorded, but not all of the code was analyzed."}</Empty>,
    },
    {
      key: "network", label: "Network", count: e.network.filter((n) => n.status !== "Not done yet").length,
      panel: (
        <>
          <p className={s.intro}>Addresses from its manifest, and code linked to sending data.</p>
          <Table
            label="Network" kind="network" head={["Target", "Type", "Status", "Evidence"]}
            rows={e.network.map((n) => ({ id: n.id, cells: [n.kind === "Site access" || n.kind === "Outside address" ? <code key="t">{n.target}</code> : <strong key="t">{n.target}</strong>, n.kind, <Pill key="s">{n.status}</Pill>, n.evidence] }))}
          />
        </>
      ),
    },
    {
      key: "governance", label: "Governance", count: current ? e.rules.length : null,
      panel: e.rules.length || e.unmatchedRules.length ? (
        <>
          <p className={s.intro}>Policy rules checked against the extension and its store listing.</p>
          {e.rules.length > 0 ? (
            <ul className={s.list}>
              {e.rules.map((g) => (
                <li key={`${g.id}|${g.status}`}>
                  <div><h3>{g.title}</h3><Pill>{g.status}</Pill></div>
                  {g.facts.length > 0 && <p>{g.facts.join(" ")}</p>}
                  <p className={s.source}>{g.book}</p>
                </li>
              ))}
            </ul>
          ) : <Empty>No policy rule matched.</Empty>}
          {e.unmatchedRules.length > 0 && (
            <details className={s.unmatched}>
              <summary>Checked, and didn’t match <Icon name="chevronDown" size={16} /></summary>
              <ul>{e.unmatchedRules.map((t) => <li key={t}>{t}</li>)}</ul>
            </details>
          )}
        </>
      ) : <Empty>{current ? "This report holds no policy rule results." : older}</Empty>,
    },
    {
      key: "coverage", label: "Coverage", count: e.coverage.length,
      panel: (
        <>
          <p className={s.intro}>What the scan read, and how far it got.</p>
          <Table
            label="Coverage" kind="coverage" head={["Part of the scan", "Status", "Covered"]}
            rows={e.coverage.map((c) => ({ id: c.id, cells: [<span key="n" className={s.part}><strong>{c.name}</strong>{c.what}</span>, <Pill key="s">{c.status}</Pill>, c.detail || c.files.length ? <Covered key="c" c={c} /> : NONE] }))}
          />
        </>
      ),
    },
  ] as const;

  return (
    <section className={s.root} id="evidence" aria-labelledby="evidence-heading">
      <h2 id="evidence-heading">Evidence and technical details</h2>
      <p className={s.sub}>What the scan read, and what each part of it recorded.</p>
      <div className={s.editor}>
        <Tabs
          id="evidence" label="Evidence and technical details"
          classNames={{ list: s.tabs, tab: s.tab, panel: s.panel }}
          tabs={tabs.map((t) => ({ key: t.key, label: <>{t.label} {t.count !== null && <span className={s.count}>{t.count}</span>}</> }))}
          panels={tabs.map((t) => t.panel)}
        />
        <p className={s.status}><span>Static scan</span>{code?.detail && <span>{code.detail.replace(/\.$/, "")}</span>}</p>
      </div>
    </section>
  );
}
