import type { CSSProperties } from "react";
import { Icon } from "@/components/report/Icons";
import { AppIcon, FILL } from "./AppIcon";
import { HeroLoop } from "./HeroLoop";
import { shortName } from "./exampleTiles";
import type { ExampleScan } from "./examples";
import x from "./Section.module.css";
import s from "./HeroDemo.module.css";

/*
 * The homepage's opening, inside one browser window: the page's heading, and
 * our extension in use. It is added from the store, the loose extensions fly
 * into its grid, get their results, are paused with one click, and are turned
 * off before a bank and a shop open. At each step a label says what is going
 * on, and its arrow points at the thing itself.
 *
 * The popup is drawn after packages/extension: change both together. HeroLoop
 * says which step is on, and the CSS what it looks like.
 */

/** What we are, under the heading. */
const LINE = "A free manager for Chrome extensions, with security built in.";
/** What each step says. The arrows' ends are places in the stage, which is 600 by 416. */
const CALLS = [
  { id: "add", title: "Add it to Chrome", text: "Free. No account needed.", line: "M-30 215Q-20 215 -20 205V97Q-20 87 -10 87H513Q523 87 523 79V72", head: "m518 77 5-5 5 5" },
  { id: "everyday", title: "Everyday", text: "All your extensions, in one place.", line: "M-30 215Q-20 215 -20 205V85Q-20 75 -10 75H14", head: "m9 70 5 5-5 5" },
  { id: "check", title: "Security check", text: "See which ones need a look.", line: "M-30 215H28", head: "m23 210 5 5-5 5" },
  { id: "pause", title: "Pause all", text: "Turn everything off with one click.", line: "M-30 215Q-20 215 -20 205V115Q-20 105 -10 105H526Q534 105 534 98V96", head: "m529 101 5-5 5 5" },
  { id: "privacy", title: "Privacy", text: "For banking, shopping and more.", line: "M-30 215Q-20 215 -20 205V115Q-20 105 -10 105H143Q151 105 151 98V96", head: "m146 101 5-5 5 5" },
  { id: "site", title: "Then bank or shop", text: "What you turned off can’t read the page.", line: "M-30 215Q-20 215 -20 225V346Q-20 356 -10 356H120", head: "m115 351 5 5-5 5" },
] as const;

/** What Chrome asks before it adds us, as in our manifest. */
const PERMISSIONS = [
  { icon: "list", text: "Manage your apps, extensions, and themes" },
  { icon: "network", text: "Read and change your data on extensionshield.com" },
] as const;

/** The two private pages, opened once the extensions are off. */
const SITES = [
  { id: "bank", tab: "Banking", icon: "M3.5 20h17M5.5 17V10m4.3 7V10m4.4 7V10m4.3 7V10M3.5 8 12 3.5 20.5 8Z", url: "bank.example", title: "Your bank", field: "Password", typed: ["••••", "••••"], button: "Sign in" },
  { id: "shop", tab: "Shopping", icon: "M6 8.5h12l1 12H5ZM9 11V7a3 3 0 0 1 6 0v4", url: "shop.example/checkout", title: "Checkout", field: "Card number", typed: ["••••", "••••", "••••", "1234"], button: "Pay" },
] as const;

/** More made-up extensions, so the grid looks like a real browser's. */
const OTHERS = [
  { name: "Password vault", everySite: true, stays: true },
  { name: "Grammar helper", everySite: true, stays: false },
  { name: "Dictionary", everySite: false, stays: false },
  { name: "Translator", everySite: false, stays: false },
];

/** Where each one lies in the pile, as a part of the popup's size, and its tilt in degrees. */
const PILE = [
  [0.11, 0.46, -16], [0.34, 0.41, 10], [0.56, 0.5, -9], [0.82, 0.43, 15],
  [0.22, 0.76, 12], [0.46, 0.83, -13], [0.7, 0.72, 8], [0.9, 0.8, -10],
] as const;

/** The popup shows what needs attention first. */
const ORDER = { block: 0, review: 1, allow: 2 } as const;

type Vars = CSSProperties & Record<`--${string}`, string | number>;

/** An extension with a face: awake while it is loose, asleep once it is turned off. */
function Face({ name, look, asleep }: { name: string; look: number; asleep?: boolean }) {
  if (asleep) {
    return (
      <svg aria-hidden="true" viewBox="0 0 40 40">
        <rect width="40" height="40" rx="10" fill="#8b9691" />
        <path d="M9.5 17.5q4 3.6 8 0m5 0q4 3.6 8 0M17 27h6" fill="none" stroke="#fff" strokeWidth="2.2" strokeLinecap="round" />
      </svg>
    );
  }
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
          <span className={s.address}><Icon name="lock" size={11} /><span className={s.urls}>
            <span>chromewebstore.google.com/detail/extension-shield</span>
            {SITES.map((e) => <span key={e.id} data-site={e.id}>{e.url}</span>)}
          </span></span>
          {/* eslint-disable-next-line @next/next/no-img-element -- a small static SVG */}
          <img className={s.pin} src="/_web/extension-shield-logo.svg" alt="" width={24} height={24} />
        </div>

        <div className={s.words}>
          <h1 id="home-title" className={x.title}>{headline}</h1>
          <p className={x.lead}>{LINE}</p>
          <ul className={s.calls}>
            {CALLS.map((c) => (
              <li key={c.id} data-call={c.id}>
                <p><b>{c.title}</b><i /></p>
                <p>{c.text}</p>
              </li>
            ))}
          </ul>
          <p className={s.kinds} aria-hidden="true">
            {SITES.map((e) => <span key={e.id} data-site={e.id}><svg aria-hidden="true" viewBox="0 0 24 24"><path d={e.icon} /></svg>{e.tab}</span>)}
          </p>
        </div>

        <div className={s.stage} aria-hidden="true">
          <div className={s.store}>
            {/* eslint-disable-next-line @next/next/no-img-element -- a small static SVG */}
            <img src="/_web/extension-shield-logo.svg" alt="" width={56} height={56} />
            <p><b>ExtensionShield</b><span>extensionshield.com</span></p>
            <span className={s.add}><span>Add to Chrome</span><span><Icon name="check" size={15} />Added</span></span>
          </div>

          <div className={s.page}>
            {SITES.map((e) => (
              <div key={e.id} className={s.form} data-site={e.id}>
                <p className={s.formHead}><span><svg aria-hidden="true" viewBox="0 0 24 24"><path d={e.icon} /></svg></span><b>{e.title}</b></p>
                <p className={s.field}>{e.field}<span>{e.typed.map((d, i) => <i key={i} style={{ "--i": i } as Vars}>{d}</i>)}</span></p>
                <p className={s.go}>{e.button}</p>
              </div>
            ))}
            <p className={s.asleep}>
              {turnedOff.map((e) => <Face key={e.name} name={e.name} look={0} asleep />)}
              <b>{turnedOff.length} off. They can’t read this page.</b>
            </p>
          </div>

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

          <div className={s.dialog}>
            <p className={s.dialogHead}>
              {/* eslint-disable-next-line @next/next/no-img-element -- a small static SVG */}
              <img src="/_web/extension-shield-logo.svg" alt="" width={36} height={36} />
              Add “ExtensionShield”?
            </p>
            <p>It can:</p>
            {PERMISSIONS.map((e) => <p key={e.text} className={s.permission}><Icon name={e.icon} size={14} />{e.text}</p>)}
            <p className={s.buttons}><span>Cancel</span><span>Add extension</span></p>
          </div>

          <svg aria-hidden="true" className={s.arrows} viewBox="0 0 600 416">
            {CALLS.map((c) => <g key={c.id} data-call={c.id}><path d={c.line} pathLength={1} /><path d={c.head} /></g>)}
          </svg>

          <svg aria-hidden="true" className={s.cursor} viewBox="0 0 16 22"><path d="M1 1v17l4.6-4.2 3 6.6 3.1-1.4-3-6.400H15Z" /></svg>
        </div>
      </HeroLoop>

      <figcaption className="visually-hidden">
        {`${note} ExtensionShield is added to Chrome, and the other extensions are sorted into its window, each with a switch and a result. They are made up. `}
        {all.map((e) => `${e.name}: ${e.label}. `).join("")}
        {`Pause all turns every one off with one click. Privacy shows the ones that can read every site and turns off all but the one you keep, before a bank and a shop are opened.`}
      </figcaption>
    </figure>
  );
}
