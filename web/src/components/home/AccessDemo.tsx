"use client";

import { useRef } from "react";
import { Icon, LAYER_ICON } from "@/components/report/Icons";
import type { ExampleFact, ExampleScan } from "./examples";
import { useReveal } from "./usePlayback";
import x from "./Section.module.css";
import s from "./AccessDemo.module.css";

/** Four made-up sites a broad permission covers. Unbranded, on example.com. */
const SITES = [
  { key: "mail", name: "Email", host: "mail.example.com", reach: "Messages you read" },
  { key: "shop", name: "Shopping", host: "shop.example.com", reach: "Your address and card form" },
  { key: "bank", name: "Bank", host: "bank.example.com", reach: "Balances on screen" },
  { key: "docs", name: "Docs", host: "docs.example.com", reach: "Documents you open" },
] as const;

type Site = (typeof SITES)[number];

/** How a deciding fact reads in the found view's sentence. */
const REASON: Record<ExampleFact["kind"], (text: string) => string> = {
  reach: (t) => `it could reach ${t}`,
  listing: (t) => `its listing has ${t}`,
  code: (t) => `its code has ${t}`,
};

/** A page's outline, drawn only as shapes: no real content, no numbers. */
function Page({ site }: { site: Site["key"] }) {
  switch (site) {
    case "mail":
      return (
        <div className={s.mail}>
          {[0, 1, 2, 3].map((i) => (
            <span key={i} className={s.row}><i /><b /><b /></span>
          ))}
        </div>
      );
    case "shop":
      return (
        <div className={s.form}>
          <span className={s.field}><b /></span>
          <span className={s.field}><b /></span>
          <span className={s.field} data-card=""><b />•••• ••••</span>
          <span className={s.buy} />
        </div>
      );
    case "bank":
      return (
        <div className={s.bank}>
          <b className={s.balance} />
          <span className={s.bars}><i /><i /><i /><i /><i /></span>
        </div>
      );
    case "docs":
      return (
        <div className={s.doc}>
          <b className={s.docTitle} />
          <b /><b /><b /><b />
        </div>
      );
  }
}

/**
 * "What access comes with it?" A broad permission shown on four made-up sites,
 * with a switch between what the extension could reach and what the scan
 * found. The switch is a radio group styled with :has(), so it works by
 * keyboard and without JavaScript; script only times the entrance.
 */
export function AccessDemo({ scan, warning }: { scan: ExampleScan; warning: string }) {
  const ref = useRef<HTMLDivElement>(null);
  const stage = useReveal(ref, 0.35);
  const decider = scan.layers.find((l) => l.deciding);
  const reasons = decider?.facts.map((f) => REASON[f.kind](f.text.toLowerCase())).join(" and ");
  const codeClear = scan.layers.every((l) => l.facts.every((f) => f.kind !== "code"));

  return (
    <section id="the-problem" className={s.section} aria-labelledby="problem-heading">
      <div className={s.top}>
        <header className={s.intro}>
          <p className={x.kicker}>Access</p>
          <h2 id="problem-heading" className={x.title}>You want one feature. What access comes with it?</h2>
          <p className={x.lead}>
            A permission is what an extension could reach. The scan checks what its code is built to do with it.
          </p>
        </header>

        <fieldset className={s.switch}>
          <legend className={x.srOnly}>Show the example extension’s</legend>
          <label>
            <input type="radio" name="access-view" value="reach" defaultChecked />
            <span>What it could reach</span>
          </label>
          <label>
            <input type="radio" name="access-view" value="found" />
            <span>What the scan found</span>
          </label>
        </fieldset>
      </div>

      <div ref={ref} className={s.demo} data-reveal={stage}>

        <figure className={s.window}>
          <div className={s.chrome} aria-hidden="true">
            <span className={s.dots}><i /><i /><i /></span>
            <ul className={s.tabs}>
              {SITES.map((site, i) => (
                <li key={site.key} style={{ "--i": i } as React.CSSProperties}>
                  <span className={s.favicon}>{site.name[0]}</span>
                  {site.name}
                </li>
              ))}
            </ul>
          </div>

          <p className={s.ask}>
            <span className={s.appIcon} aria-hidden="true"><Icon name="file" size={14} /></span>
            <span><strong>{scan.name}</strong> asks to</span>
            <q className={s.warning}>{warning}</q>
          </p>

          <ul className={s.sites}>
            {SITES.map((site, i) => (
              <li key={site.key} className={s.site} style={{ "--i": i } as React.CSSProperties}>
                <span className={s.host}>
                  <span className={s.favicon} aria-hidden="true">{site.name[0]}</span>
                  {site.host}
                </span>
                <div className={s.page} aria-hidden="true">
                  <Page site={site.key} />
                </div>
                <p className={s.mark}>
                  <span className={s.kind} data-view="reach">Could reach</span>
                  <span className={s.kind} data-view="found">Found in code</span>
                  <span className={s.markText} data-view="reach">{site.reach}</span>
                  <span className={s.markText} data-view="found">No code findings</span>
                </p>
              </li>
            ))}
          </ul>

          <div className={s.result}>
            <p data-view="reach">
              <strong>Could reach 4 of 4 sites.</strong> Access is what it asks for, not something we saw it do.
            </p>
            <div data-view="found">
              <ul className={s.layers}>
                {scan.layers.map((l) => (
                  <li key={l.dimension} data-tone={l.tone}>
                    <Icon name={LAYER_ICON[l.dimension]} size={14} />
                    <span>{l.name}</span>
                    <strong>{l.levelLabel}</strong>
                  </li>
                ))}
              </ul>
              <p className={s.verdict} data-tone={scan.tone}>
                <strong>{scan.verdictLabel}</strong>
                {reasons ? `, ${scan.decidedBy.replace(/^Decided/, "decided")}: ${reasons}.` : `. ${scan.sentence}`}
                {codeClear && " Nothing in its code was flagged."}
              </p>
            </div>
          </div>
          <figcaption className={s.caption}>Made-up extension and sites. Access isn’t the same as misuse: many good extensions need broad access to work.</figcaption>
        </figure>
      </div>
    </section>
  );
}
