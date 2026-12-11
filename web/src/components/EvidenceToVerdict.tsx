/**
 * Homepage illustration: extension evidence becoming a verdict.
 *
 * Pure server-rendered markup + CSS (see .ev-* in app/globals.css). No client
 * JavaScript. Motion is a one-pass CSS sequence: each evidence row is read,
 * the matching decision rule lights up, then the verdict appears. Under
 * prefers-reduced-motion the final state is shown statically.
 *
 * The example is illustrative and simplified. It is not a real scan and does
 * not reproduce the production decision table's rules.
 */
const EVIDENCE = [
  { area: "Permissions", finding: "storage, tabs", state: "ok" },
  { area: "Host access", finding: "All websites", state: "flag" },
  { area: "Network destinations", finding: "2 external hosts", state: "flag" },
  { area: "Remote code", finding: "None found", state: "ok" },
  { area: "Store listing", finding: "Privacy disclosures present", state: "ok" },
] as const;

const RULES = [
  { when: "Evidence complete, nothing of concern", verdict: "Allow", tone: "allow" },
  { when: "Something needs a human look", verdict: "Needs review", tone: "review", match: true },
  { when: "Clear evidence of harm", verdict: "Block", tone: "block" },
] as const;

export function EvidenceToVerdict() {
  return (
    <figure className="ev" aria-labelledby="ev-caption">
      <div className="ev-grid">
        <div className="ev-panel">
          <p className="ev-label">Evidence from the extension&apos;s own files</p>
          <ol className="ev-rows">
            {EVIDENCE.map((e, i) => (
              <li key={e.area} className={`ev-row ev-${e.state}`} style={{ "--i": i } as React.CSSProperties}>
                <span className="ev-area">{e.area}</span>
                <span className="ev-finding">{e.finding}</span>
                <span className="ev-mark" aria-label={e.state === "flag" ? "flagged" : "no concern"} />
              </li>
            ))}
          </ol>
        </div>

        <div className="ev-flow" aria-hidden="true">
          <span />
        </div>

        <div className="ev-panel">
          <p className="ev-label">Decision table</p>
          <ol className="ev-rules">
            {RULES.map((r) => (
              <li key={r.verdict} className={`ev-rule ev-${r.tone}${"match" in r ? " ev-match" : ""}`}>
                <span className="ev-when">{r.when}</span>
                <span className="ev-then">{r.verdict}</span>
              </li>
            ))}
          </ol>
          <p className="ev-verdict" role="status">
            <span className="ev-verdict-label">Verdict</span>
            <span className="ev-verdict-value">Needs review</span>
          </p>
        </div>
      </div>
      <figcaption id="ev-caption">
        Illustrative, simplified example. Every verdict links back to the evidence behind it.
      </figcaption>
    </figure>
  );
}
