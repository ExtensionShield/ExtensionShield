"use client";

import { useRef, type CSSProperties } from "react";
import { Icon, type IconName } from "@/components/report/Icons";
import { DECISION_CODE_URL, DECISION_ROWS } from "@/content/methodology";
import { GITHUB_URL } from "@/lib/site";
import { useReveal } from "./usePlayback";
import x from "./Section.module.css";
import s from "./OpenByDesign.module.css";

const VERDICT = {
  ALLOW: { text: "Allowed", tone: "allow" },
  NEEDS_REVIEW: { text: "Needs review", tone: "review" },
  BLOCK: { text: "Blocked", tone: "block" },
} as const;

/** Rows R3 to R6 in plain words. R1 and R2 are an organization's own lists, so they are one comment. */
const CONDITION: Record<string, string | null> = {
  R3: 'any_check_finds("violation")',
  R4: 'any_check_finds("concern")',
  R5: "not all_code_analyzed()",
  R6: null,
};

/** One line of the code view; `rule` is the row's place in the order it is checked. */
type Line = { n: number; kind: "def" | "comment" | "if" | "return"; text?: string; rule?: number; tone?: string; note?: string };

function lines(): Line[] {
  const out: Line[] = [
    { n: 1, kind: "def" },
    { n: 2, kind: "comment", text: "An organization’s own blocklist and exceptions come first." },
  ];
  DECISION_ROWS.filter((r) => r.id in CONDITION).forEach((r, rule) => {
    const v = VERDICT[r.verdict];
    const cond = CONDITION[r.id];
    if (cond) out.push({ n: out.length + 1, kind: "if", text: cond, rule });
    out.push({ n: out.length + 1, kind: "return", text: v.text, tone: v.tone, rule, note: cond ? undefined : "limited to the checks performed" });
  });
  return out;
}

const LINES = lines();

const POINTS: { icon: IconName; title: string; text: string; href: string; link: string; external?: boolean }[] = [
  {
    icon: "code",
    title: "Open source, MIT license",
    text: "The scanner, every check it runs and these rules are public. Anyone can read them, run them or audit them.",
    href: GITHUB_URL,
    link: "Browse the code on GitHub",
    external: true,
  },
  {
    icon: "shieldCheck",
    title: "Honest about gaps",
    text: "If part of an extension couldn’t be analyzed, the report says so. A gap is never read as a clean result.",
    href: "/research/methodology#coverage",
    link: "How coverage works",
  },
  {
    icon: "people",
    title: "Built with contributors",
    text: "Flag a wrong verdict, suggest a check or send a fix. You don’t need to write code to help.",
    href: "/community",
    link: "Join the community",
  },
];

type Vars = CSSProperties & Record<`--${string}`, string | number>;

/**
 * "Open by design": the decision rules as a short piece of readable code
 * beside three plain points with their links. On first view the lines arrive
 * and each rule is checked in order, as the engine does.
 */
export function OpenByDesign() {
  const ref = useRef<HTMLDivElement>(null);
  const stage = useReveal(ref, 0.35);

  return (
    <section id="open-by-design" className={s.section} aria-labelledby="open-heading">
      <header className={s.intro}>
        <p className={x.kicker}>Open by design</p>
        <h2 id="open-heading" className={x.title}>Code you can read</h2>
        <p className={x.lead}>
          ExtensionShield is open source. The checks that run on every extension, and the rules that turn them into a verdict,
          are public. You never have to take a verdict on trust.
        </p>
      </header>

      <div className={s.layout}>
        <figure className={s.code} ref={ref} data-reveal={stage}>
          <div className={s.bar}>
            <span className={s.dots} aria-hidden="true"><i /><i /><i /></span>
            <span className={s.tab}><Icon name="file" size={13} />decision.py<span className={s.simplified}>simplified</span></span>
            <span className={s.licence}>MIT License</span>
          </div>
          <pre className={s.pre} aria-label="The decision rules, simplified from resolve() in decision.py">
            <code>
              {LINES.map((l, i) => {
                const style: Vars = { "--i": i, ...(l.rule !== undefined ? { "--r": l.rule } : {}) };
                return (
                  <span key={l.n} className={s.line} data-kind={l.kind} data-checked={l.rule !== undefined || undefined} style={style}>
                    <span className={s.num} aria-hidden="true">{l.n}</span>
                    {l.kind === "def" && <span><b>def</b> <em>resolve</em>(report):</span>}
                    {l.kind === "comment" && <span className={s.indent}><i># {l.text}</i></span>}
                    {l.kind === "if" && <span className={s.indent}><b>if</b> {l.text}:</span>}
                    {l.kind === "return" && (
                      <span className={l.note ? s.indent : s.indent2}>
                        <b>return</b> <span className={s.str} data-tone={l.tone}>&quot;{l.text}&quot;</span>
                        {l.note && <i>  # {l.note}</i>}
                      </span>
                    )}
                  </span>
                );
              })}
            </code>
          </pre>
          <figcaption className={s.caption}>
            Simplified from <code>resolve()</code>. The first rule that matches sets the verdict, and every report names it.{" "}
            <a href={DECISION_CODE_URL} rel="noopener noreferrer">Read the real code <span aria-hidden="true">↗</span></a>
          </figcaption>
        </figure>

        <ul className={s.points}>
          {POINTS.map((p) => (
            <li key={p.title}>
              <span className={s.icon} aria-hidden="true"><Icon name={p.icon} size={18} /></span>
              <h3>{p.title}</h3>
              <p>{p.text}</p>
              <a href={p.href} rel={p.external ? "noopener noreferrer" : undefined}>
                {p.link} <span aria-hidden="true">{p.external ? "↗" : "→"}</span>
              </a>
            </li>
          ))}
        </ul>
      </div>
    </section>
  );
}
