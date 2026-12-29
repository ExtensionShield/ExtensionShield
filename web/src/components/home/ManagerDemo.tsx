"use client";

import { useEffect, useRef, useState, type CSSProperties } from "react";
import { AppIcon } from "./AppIcon";
import { ModeSwitch } from "./ModeSwitch";
import { shortName } from "./exampleTiles";
import type { ExampleScan } from "./examples";
import { useReveal } from "./useReveal";
import s from "./ManagerDemo.module.css";

/*
 * Our popup in its big grid view, used the way someone would in a day: Everyday
 * for normal browsing, Privacy before they bank or pay. The two choices above
 * it are radio buttons, so they work by keyboard and without JavaScript: the
 * CSS shows the matching picture with :has(). The same two buttons drawn in the
 * popup are labels for them. Pause all is only in the popup, as a real button.
 * The popup is drawn after packages/extension.
 *
 * When first seen, a cursor opens Privacy and uses it once (under five
 * seconds), then the picture rests. Touching a choice ends that at once.
 */

const VIEWS = [
  { value: "everyday", name: "Everyday" },
  { value: "privacy", name: "Privacy" },
] as const;
type View = (typeof VIEWS)[number]["value"];

/** When the cursor presses Privacy, and then Turn off, in ms. Meets the "guide" keyframes. */
const FILM = { privacy: 1850, off: 3250, end: 4300 };
/** How long a visitor who chooses Privacy sees the question before the answer. */
const ASK = 1100;

/** More made-up extensions, so the grid looks like a real browser's. */
const OTHERS = [
  { name: "Password vault", everySite: true, stays: true },
  { name: "Grammar helper", everySite: true, stays: false },
  { name: "Dictionary", everySite: true, stays: false },
  { name: "Translator", everySite: true, stays: false },
];
const ORDER = { block: 0, review: 1, allow: 2 } as const;

function cards(scans: readonly ExampleScan[]) {
  const own = scans.map((e) => ({
    name: shortName(e.name),
    tone: e.tone,
    label: e.verdictLabel,
    everySite: e.layers.some((l) => l.facts.some((f) => f.kind === "reach")),
    stays: false,
    off: e.tone === "block",
  }));
  const allowed = own.find((e) => e.tone === "allow")?.label ?? "Allowed";
  const all = [...own.sort((a, b) => ORDER[a.tone] - ORDER[b.tone]), ...OTHERS.map((e) => ({ ...e, tone: "allow" as const, label: allowed, off: false }))];
  const everySite = all.filter((e) => e.everySite);
  return all.map((e, i) => ({ ...e, at: i, privacyAt: Math.max(0, everySite.indexOf(e)) }));
}

export function ManagerDemo({ scans, note }: { scans: readonly ExampleScan[]; note: string }) {
  const ref = useRef<HTMLElement>(null);
  const stage = useReveal(ref, 0.45);
  const [view, setView] = useState<View>("everyday");
  const [asking, setAsking] = useState(false);
  const [paused, setPaused] = useState(false);
  const [touched, setTouched] = useState(false);
  const film = stage === "play" && !touched;

  useEffect(() => {
    if (!film) return;
    const timers = [
      setTimeout(() => { setView("privacy"); setAsking(true); }, FILM.privacy),
      setTimeout(() => setAsking(false), FILM.off),
    ];
    return () => timers.forEach(clearTimeout);
  }, [film]);

  useEffect(() => {
    if (!touched || !asking) return;
    const timer = setTimeout(() => setAsking(false), ASK);
    return () => clearTimeout(timer);
  }, [touched, asking]);

  const choose = (next: View) => {
    setTouched(true);
    setPaused(false);
    setView(next);
    setAsking(next === "privacy" && !matchMedia("(prefers-reduced-motion: reduce)").matches);
  };

  const togglePause = () => {
    setTouched(true);
    setAsking(false);
    setPaused(!paused);
    setView("everyday");
  };

  const list = cards(scans);
  const reading = list.filter((e) => e.everySite && !e.off);
  const turnedOff = reading.filter((e) => !e.stays);

  return (
    <div className={s.demo} data-asking={asking || undefined} data-paused={paused || undefined}>
      <ModeSwitch name="manage" legend="Show ExtensionShield on" modes={VIEWS} value={paused ? null : view} onChange={choose} />

      <figure ref={ref} className={s.figure} data-reveal={stage} data-film={film || undefined}>
        <div className={s.window}>
          <p className={s.head} aria-hidden="true">
            {/* eslint-disable-next-line @next/next/no-img-element -- a small static SVG */}
            <img src="/_web/extension-shield-logo.svg" alt="" width={32} height={32} />
            <b>ExtensionShield</b>
            <svg aria-hidden="true" viewBox="0 0 24 24"><path d="M5 7h14M5 12h14M5 17h14" /></svg>
            <svg aria-hidden="true" viewBox="0 0 24 24" data-on=""><path d="M5 5h5v5H5zM14 5h5v5h-5zM5 14h5v5H5zM14 14h5v5h-5z" /></svg>
            <i />
            <svg aria-hidden="true" viewBox="0 0 24 24"><path d="M19.5 14.2A8 8 0 0 1 9.8 4.5a8 8 0 1 0 9.7 9.7Z" /></svg>
            <svg aria-hidden="true" viewBox="0 0 24 24"><path d="M10.5 17.5a7 7 0 1 0 0-14 7 7 0 0 0 0 14Zm5-2 5 5" /></svg>
          </p>
          <div className={s.tabs}>
            <label htmlFor="manage-everyday" className={s.tabEveryday} aria-hidden="true">Everyday</label>
            <label htmlFor="manage-privacy" className={s.tabPrivacy} aria-hidden="true">Privacy</label>
            <button type="button" className={s.tabPause} aria-label={paused ? "Resume" : "Pause all"} onClick={togglePause}>
              <span className={s.pauseWords} aria-hidden="true"><i />Pause all</span>
              <span className={s.resumeWords} aria-hidden="true"><svg aria-hidden="true" viewBox="0 0 24 24"><path d="M8 5.6v12.8a1 1 0 0 0 1.5.8l10-6.4a1 1 0 0 0 0-1.6l-10-6.4A1 1 0 0 0 8 5.6z" /></svg>Resume</span>
            </button>
          </div>

          <div className={`${s.lead} ${s.leadAsk}`} aria-hidden="true">
            <p><b>{reading.length} can read every site</b><span>Turn off before you bank or pay.</span></p>
            <span className={s.go}>Turn off {turnedOff.length}</span>
          </div>
          <div className={`${s.lead} ${s.leadOff}`} aria-hidden="true">
            <p><b>{turnedOff.length} off for now</b><span>Reload pages you had open.</span></p>
            <label htmlFor="manage-everyday" className={s.back}>Turn back on</label>
          </div>
          <div className={`${s.lead} ${s.leadPaused}`} aria-hidden="true"><p><b>All paused</b></p></div>

          <ul aria-hidden="true">
            {list.map((e) => (
              <li
                key={e.name}
                data-every={e.everySite || undefined}
                data-stays={e.stays || undefined}
                data-off={e.off || undefined}
                style={{
                  "--i": e.at,
                  "--x": e.at % 4, "--y": Math.floor(e.at / 4), "--px": e.privacyAt % 4, "--py": Math.floor(e.privacyAt / 4),
                  "--sx": e.at % 2, "--sy": Math.floor(e.at / 2), "--spx": e.privacyAt % 2, "--spy": Math.floor(e.privacyAt / 2),
                } as CSSProperties}
              >
                <div className={s.card}>
                  <AppIcon name={e.name} className={s.icon} />
                  <span className={s.switch}><i /></span>
                  <span className={s.name}>{e.name}</span>
                  <span className={s.pill} data-tone={e.tone}>{e.label}</span>
                  {e.stays && <span className={s.stays}>Stays on</span>}
                </div>
              </li>
            ))}
          </ul>

          <svg className={s.cursor} aria-hidden="true" viewBox="0 0 16 22"><path d="M1 1v17l4.6-4.2 3 6.6 3.1-1.4-3-6.4H15Z" /></svg>
        </div>
        <figcaption className="visually-hidden">
          {`${note} ExtensionShield's window with made-up extensions, each with a switch and a result. ${list.map((e) => `${e.name}: ${e.label}`).join(". ")}. Privacy shows the ones that can read every site and turns off all but the one you keep. Pause all turns every one off.`}
        </figcaption>
      </figure>
    </div>
  );
}
