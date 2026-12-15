import type { LayerView } from "@/report/view";
import type { LayerModalRow } from "@/report/model/layerFactors";
import { Icon, LAYER_ICON } from "./Icons";
import { Tabs } from "./Tabs";
import s from "./Report.module.css";

/** The layer dialog's content: open issues, cleared checks, not analyzed, about. */
const CATEGORY_TAG: Record<string, string> = {
  code: "Code",
  threat: "Threat",
  trust: "Trust",
  access: "Permissions",
  data: "Data",
  policy: "Policy",
};

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

function CheckRow({ row, open }: { row: LayerModalRow; open: boolean }) {
  const tag = row.domainLabel || CATEGORY_TAG[row.category] || row.source || null;
  return (
    <li className={s.check} data-tone={row.tone} data-type={row.statusType}>
      <details open={open}>
        <summary>
          <Icon name={row.statusType === "issues" ? "alert" : "help"} size={16} className={s.checkGlyph} />
          <span className={s.checkMain}>
            <span className={s.checkTitle}>
              {row.title}
              {tag && <span className={s.tag}>{tag}</span>}
            </span>
            {row.evidence && (
              <span className={s.checkEvidence}>
                <span>Evidence</span> {row.evidence}
              </span>
            )}
          </span>
          <span className={s.badge} data-tone={row.tone}>{row.status}</span>
          <Icon name="chevronDown" size={16} className={s.chevron} />
        </summary>
        <div className={s.checkBody}>
          {row.description && <p className={s.plain}>{row.description}</p>}
          {row.evidenceRows.length ? (
            <dl className={s.evidenceRows}>
              {row.evidenceRows.map((e, i) => (
                <div key={`${e.key}-${i}`}>
                  <dt>{e.key}</dt>
                  <dd>{e.kind === "snippet" ? <pre>{e.value}</pre> : e.value}</dd>
                </div>
              ))}
            </dl>
          ) : (
            <p className={s.muted}>No structured evidence is available for this item.</p>
          )}
        </div>
      </details>
    </li>
  );
}

export function LayerTitle({ layer }: { layer: LayerView }) {
  const { issues, cleared, notAnalyzed } = layer.modal;
  return (
    <div className={s.dialogTitle}>
      <span className={s.layerIcon}><Icon name={LAYER_ICON[layer.layer]} size={18} /></span>
      <div>
        <h2>{layer.title}</h2>
        <p>
          {plural(issues.length, "open issue")} · {plural(cleared.length, "cleared", "cleared")} · {plural(notAnalyzed.length, "not analyzed", "not analyzed")}
        </p>
      </div>
      <p className={s.dialogStatus}>
        <span className={s.level} data-tone={layer.tone}>{layer.levelLabel}</span>
        {layer.coverageLabel && <span className={s.muted}>{layer.coverageLabel}</span>}
      </p>
    </div>
  );
}

export function LayerDetails({ layer, reputationNote }: { layer: LayerView; reputationNote: string }) {
  const { all, issues, cleared, notAnalyzed, about } = layer.modal;
  const hasChecks = [all, issues, notAnalyzed, cleared, about].some((rows) => rows.length > 0);
  const hasReputation = [...issues, ...notAnalyzed, ...cleared].some((r) => r.domain === "reputation-maintenance");
  const firstOpen = issues[0]?.id ?? notAnalyzed[0]?.id ?? null;
  // The first tab with rows opens, as on the current site; About when none has.
  const firstWithRows = [issues, cleared, notAnalyzed].findIndex((rows) => rows.length > 0);
  const initial = firstWithRows === -1 ? 3 : firstWithRows;
  const statusText = `${layer.levelLabel}${layer.coverageLabel ? ` (${layer.coverageLabel.toLowerCase()})` : ""}.`;

  return (
    <div className={s.dialogContent}>
      {!hasChecks && <p className={s.muted}>No checks are available for this layer.</p>}
      {hasReputation && reputationNote && <p className={s.note}>{reputationNote}</p>}
      <Tabs
        label={`${layer.title} detail sections`}
        initial={initial}
        classNames={{ list: s.pillTabs, tab: s.pillTab, panel: s.pillPanel }}
        tabs={[
          { key: "issues", label: <>Open issues <span>{issues.length}</span></> },
          { key: "cleared", label: <>Cleared <span>{cleared.length}</span></> },
          { key: "unknown", label: <>Not analyzed <span>{notAnalyzed.length}</span></> },
          { key: "about", label: <>About <span>{about.length}</span></> },
        ]}
        panels={[
          issues.length ? (
            <ul className={s.checks}>{issues.map((r) => <CheckRow key={r.id} row={r} open={r.id === firstOpen} />)}</ul>
          ) : <p className={s.muted}>No open issues were reported for this layer.</p>,
          cleared.length ? (
            <ul className={s.cleared}>
              {cleared.map((c, i) => (
                <li key={`${c.label}-${i}`}>
                  <Icon name="check" size={14} />
                  <span>
                    <strong>{c.label}</strong>
                    {c.desc && <span className={s.muted}>{c.desc}</span>}
                  </span>
                </li>
              ))}
            </ul>
          ) : <p className={s.muted}>No cleared checks are available for this layer.</p>,
          notAnalyzed.length ? (
            <>
              <ul className={s.checks}>{notAnalyzed.map((r) => <CheckRow key={r.id} row={r} open={r.id === firstOpen} />)}</ul>
              <p className={s.note}>Coverage unavailable - treat as unknown, not safe.</p>
            </>
          ) : <p className={s.muted}>No checks are marked not analyzed for this layer.</p>,
          <>
            <div className={s.about}>
              <span className={s.label}>Layer status</span>
              <p>{statusText}</p>
            </div>
            {about.length ? (
              <ul className={s.aboutList}>{about.map((r) => <li key={r.id}>{r.text}</li>)}</ul>
            ) : <p className={s.muted}>No additional layer details are available in this scan.</p>}
          </>,
        ]}
      />
    </div>
  );
}
