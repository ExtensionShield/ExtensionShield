"use client";

import { useRef } from "react";
import { Icon } from "@/components/report/Icons";
import type { HomepageContent, SectionIntro } from "@/content/contract";
import { GITHUB_URL } from "@/lib/site";
import type { Showcase } from "@/scan/server";
import { ModeSwitch } from "./ModeSwitch";
import { ScanPipeline } from "./ScanPipeline";
import { SectionHead } from "./SectionHead";
import { useReveal } from "./useReveal";
import c from "./CheckViews.module.css";
import s from "./OpenSource.module.css";

/** One for each step; the last one is our logo. */
const STEP_ICONS = ["people", "code", null] as const;

const MODES = [
  { value: "check", name: "How we check" },
  { value: "improve", name: "How we improve" },
] as const;

/**
 * How a check works, and how it keeps improving: one report, one public fix, a
 * better check for everyone. The empty spans keep older links working.
 */
export function OpenSource({ intro, steps, showcase }: Pick<HomepageContent, "steps"> & { intro: SectionIntro; showcase: Showcase | null }) {
  const ref = useRef<HTMLOListElement>(null);
  const stage = useReveal(ref, 0.35);

  return (
    <section id="open-source" className={`${c.section} ${c.follows} ${s.section}`} aria-labelledby="open-source-heading">
      <span id="step-by-step-guide" />
      <span id="how-verdicts-are-decided" />
      <header className={c.top}>
        <div className={c.intro}>
          <SectionHead id="open-source-heading" intro={intro} />
        </div>
      </header>

      <ModeSwitch name="open" legend="Show" modes={MODES} />

      <div className={s.check}><ScanPipeline showcase={showcase} /></div>

      <ol ref={ref} className={`${s.panel} ${s.improve}`} data-reveal={stage}>
        {steps.map((step, i) => {
          const icon = STEP_ICONS[i];
          return (
          <li key={step.title} className={s.step}>
            <span className={s.icon} aria-hidden="true">
              {icon
                ? <Icon name={icon} size={22} />
                // eslint-disable-next-line @next/next/no-img-element -- a small static SVG
                : <img src="/_web/extension-shield-logo.svg" alt="" width={28} height={28} />}
            </span>
            <h3>{step.title}</h3>
            <p>{step.text}</p>
          </li>
          );
        })}
      </ol>

      <p className={s.links}>
        <a href={GITHUB_URL} rel="noopener noreferrer">Read the code on GitHub <span aria-hidden="true">↗</span></a>
        <a href="/community">Help us build it <span aria-hidden="true">→</span></a>
      </p>
    </section>
  );
}
