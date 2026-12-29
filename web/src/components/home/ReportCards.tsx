"use client";

import { useRef, type CSSProperties } from "react";
import { Icon } from "@/components/report/Icons";
import { AppIcon } from "./AppIcon";
import { shortName } from "./exampleTiles";
import type { ExampleScan } from "./examples";
import { useReveal } from "./useReveal";
import { VerdictPanel } from "./VerdictPanel";
import s from "./ReportCards.module.css";

/*
 * Three results at a glance, one for each verdict: the verdict, and a mark for
 * each of the three things we check. The marks come from the example records,
 * and each has its words for screen readers. The section after this one shows
 * how a check gets there. When first seen the three marks arrive, then the
 * verdict they lead to (under three seconds), and the cards rest.
 */

/** What the popup calls a level. */
const LEVEL = { none: "Nothing found", note: "Note", concern: "Concern", violation: "Violation" } as const;
const MARK = { allow: "m7.5 12.3 3 3 6-6.3", review: "M12 7v6M12 16.7v.1", block: "m8.5 8.5 7 7m0-7-7 7", neutral: "M8 12h8" } as const;
const CHECK = {
  security: { name: "Security", icon: "shield" },
  privacy: { name: "Privacy", icon: "lock" },
  governance: { name: "Governance", icon: "landmark" },
} as const;

export function ReportCards({ scans, note }: { scans: readonly ExampleScan[]; note: string }) {
  const ref = useRef<HTMLElement>(null);
  const stage = useReveal(ref, 0.35);
  const shown = (["allow", "review", "block"] as const).flatMap((tone) => scans.find((e) => e.tone === tone) ?? []);

  return (
    <figure ref={ref} className={s.figure} data-reveal={stage}>
      <ul className={s.cards} aria-label="Example extensions and their verdicts">
        {shown.map((scan, i) => (
          <li key={scan.id} className={s.card} data-tone={scan.tone} style={{ "--i": i } as CSSProperties}>
            <p className={s.head}>
              <AppIcon name={shortName(scan.name)} className={s.icon} />
              <span>{shortName(scan.name)}</span>
              <span className={s.switch} aria-hidden="true"><i /></span>
            </p>
            <VerdictPanel tone={scan.tone} label={scan.verdictLabel} />
            <dl className={s.answers}>
              {scan.layers.map((l, row) => (
                <div key={l.dimension} style={{ "--row": row } as CSSProperties}>
                  <dt><Icon name={CHECK[l.dimension].icon} size={18} />{CHECK[l.dimension].name}</dt>
                  <dd data-tone={l.tone}>
                    <svg viewBox="0 0 24 24" aria-hidden="true"><path d={MARK[l.tone]} /></svg>
                    <span className="visually-hidden">{LEVEL[l.level]}</span>
                  </dd>
                </div>
              ))}
            </dl>
          </li>
        ))}
      </ul>
      <figcaption className="visually-hidden">{note} These extensions are made up.</figcaption>
    </figure>
  );
}
