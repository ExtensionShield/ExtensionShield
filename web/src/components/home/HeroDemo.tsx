import type { CSSProperties } from "react";
import { Icon } from "@/components/report/Icons";
import { AppIcon, FILL } from "./AppIcon";
import { HeroLoop } from "./HeroLoop";
import { shortName } from "./exampleTiles";
import type { ExampleScan } from "./examples";
import x from "./Section.module.css";
import s from "./HeroDemo.module.css";

/*
 * The homepage's opening, inside one browser window: the page's heading, what
 * the extension does in four short lines, and the extension doing it. A pile
 * of made-up extensions flies into our popup's grid, gets its results, is
 * paused with one click, and is turned off before banking. The line that is
 * being shown reaches over to the popup.
 *
 * The popup is drawn after packages/extension: change both together. HeroLoop
 * says which step is on, and the CSS what it looks like.
 */

/** What we are, under the heading. */
const LINE = "A free manager for Chrome extensions, with security built in.";
/** What the popup shows, one line for each step. */
const DOES = ["See them all in one place", "Know which need a look", "Pause all with one click", "Turn off before you bank"] as const;

/** More made-up extensions, so the grid looks like a real browser's. */
const OTHERS = [
  { name: "Password vault", everySite: true, stays: true },
  { name: "Grammar helper", everySite: true, stays: false },
  { name: "Dictionary", everySite: false, stays: false },
  { name: "Translator", everySite: false, stays: false },
];

/** Where each one lies in the pile, as a part of the popup's size, and its tilt in degrees. */
const PILE = [
  [0.18, 0.26, -16], [0.46, 0.19, 10], [0.6, 0.41, -9], [0.86, 0.22, 15],
  [0.3, 0.54, 12], [0.52, 0.74, -13], [0.76, 0.66, 8], [0.17, 0.82, -10],
] as const;

/** The popup shows what needs attention first. */
const ORDER = { block: 0, review: 1, allow: 2 } as const;

type Vars = CSSProperties & Record<`--${string}`, string | number>;

/** An extension with a face, while it is still loose in the pile. */
function Face({ name, look }: { name: string; look: number }) {
  return (
    <svg aria-hidden="true" className={s.face} viewBox="0 0 40 40">
      <rect width="40" height="40" rx="10" fill={FILL[name]} />
      <circle cx="13.5" cy="17" r="5" fill="#fff" /><circle cx="26.5" cy="17" r="5" fill="#fff" />
      <circle cx={13.5 + look * 1.8} cy="17.6" r="2.5" fill="#17201c" /><circle cx={26.5 + look * 1.8} cy="17.6" r="2.5" fill="#17201c" />
      <path d="M15.5 27q4.5 3.6 9 0" fill="none" stroke="#fff" strokeWidth="2.2" strokeLinecap="round" />
    </svg>
  );
}

export function HeroDemo({ headline, scans, note }: { headline: string; scans: readonly ExampleScan[]; note: string }) {
  const own = [...scans].sort((a, b) => ORDER[a.tone] - ORDER[b.tone])
    .map((e) => ({ name: shortName(e.name), tone: e.tone, label: e.verdictLabel, everySite: true, stays: false }));
  const allowed = own.find((e) => e.tone === "allow")?.label ?? "Allowed";
  const all = [...own, ...OTHERS.map((e) => ({ ...e, tone: "allow" as const, label: allowed }))];
  // The blocked one is already off when Privacy opens.
  const reading = all.filter((e) => e.everySite && e.tone !== "block");
  const turnedOff = reading.filter((e) => !e.stays);
  const everySite = all.filter((e) => e.everySite);

  return (
    <figure className={s.figure}>
      <HeroLoop>
        <div className={s.toolbar} aria-hidden="true">
          <span className={s.dots}><i /><i /><i /></span>
          <span className={s.address}><Icon name="lock" size={11} />extensionshield.com</span>
          {/* eslint-disable-next-line @next/next/no-img-element -- a small static SVG */}
          <img src="/_web/extension-shield-logo.svg" alt="" width={24} height={24} />
        </div>

        <div className={s.words}>
          <h1 id="home-title" className={x.title}>{headline}</h1>
          <p className={x.lead}>{LINE}</p>
          <ul className={s.does}>
            {DOES.map((text) => <li key={text}><span>{text}</span><i /></li>)}
          </ul>
        </div>

        <div className={s.stage} aria-hidden="true">
          <div className={s.popup}>
            <p className={s.head}>
              {/* eslint-disable-next-line @next/next/no-img-element -- a small static SVG */}
              <img src="/_web/extension-shield-logo.svg" alt="" width={26} height={26} />
              <b>ExtensionShield</b>
              <svg aria-hidden="true" viewBox="0 0 24 24"><path d="M5 7h14M5 12h14M5 17h14" /></svg>
              <svg aria-hidden="true" viewBox="0 0 24 24" data-on=""><path d="M5 5h5v5H5zM14 5h5v5h-5zM5 14h5v5H5zM14 14h5v5h-5z" /></svg>
              <svg aria-hidden="true" viewBox="0 0 24 24"><path d="M19.5 14.200A8 8 0 0 1 9.8 4.500a8 8 0 1 0 9.7 9.700Z" /></svg>
              <svg aria-hidden="true" viewBox="0 0 24 24"><path d="M10.5 17.500a7 7 0 1 0 0-14 7 7 0 0 0 0 14Zm5-2 5 5" /></svg>
            </p>
            <p className={s.tabs}>
              <span className={s.everyday}>Everyday</span>
              <span className={s.privacy}>Privacy</span>
              <span className={s.pause}>
                <span><i />Pause all</span>
                <span><svg aria-hidden="true" viewBox="0 0 24 24"><path d="M8 5.500v13l11-6.500Z" /></svg>Resume</span>
              </span>
            </p>
            <p className={`${s.says} ${s.saysPaused}`}><b>All paused</b></p>
            <p className={`${s.says} ${s.saysReading}`}><b>{reading.length} can read every site</b><span>Turn off {turnedOff.length}</span></p>
            <p className={`${s.says} ${s.saysOff}`}><b>{turnedOff.length} off for now</b></p>
          </div>

          <ul className={s.grid}>
            {all.map((e, i) => {
              const at = Math.max(0, everySite.indexOf(e));
              const [fx, fy, tilt] = PILE[i]!;
              return (
                <li
                  key={e.name}
                  data-tone={e.tone}
                  data-every={e.everySite || undefined}
                  data-stays={e.stays || undefined}
                  style={{
                    "--i": i, "--fx": fx, "--fy": fy, "--tilt": `${tilt}deg`,
                    "--x": i % 4, "--y": Math.floor(i / 4), "--px": at % 4, "--py": Math.floor(at / 4),
                    "--sx": i % 3, "--sy": Math.floor(i / 3), "--spx": at % 3, "--spy": Math.floor(at / 3),
                  } as Vars}
                >
                  <div className={s.card}>
                    <span className={s.switch}><i /></span>
                    <span className={s.name}>{e.name}</span>
                    <span className={s.pill} data-tone={e.tone}>{e.label}</span>
                    {e.stays && <span className={s.stays}>Stays on</span>}
                  </div>
                  <span className={s.icon}><span><AppIcon name={e.name} /><Face name={e.name} look={i % 3 - 1} /></span></span>
                </li>
              );
            })}
          </ul>

          <svg aria-hidden="true" className={s.cursor} viewBox="0 0 16 22"><path d="M1 1v17l4.6-4.2 3 6.6 3.1-1.4-3-6.400H15Z" /></svg>
        </div>
      </HeroLoop>

      <figcaption className="visually-hidden">
        {`${note} A pile of extensions is sorted into ExtensionShield's window, each with a switch and a result. They are made up. `}
        {all.map((e) => `${e.name}: ${e.label}. `).join("")}
        {`Pause all turns every one off with one click. Privacy shows the ones that can read every site and turns off all but the one you keep.`}
      </figcaption>
    </figure>
  );
}
