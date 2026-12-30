import type { CSSProperties } from "react";
import { Icon } from "@/components/report/Icons";
import { AppIcon, FILL } from "./AppIcon";
import { HeroLoop } from "./HeroLoop";
import { shortName } from "./exampleTiles";
import type { ExampleScan } from "./examples";
import x from "./Section.module.css";
import s from "./HeroDemo.module.css";

/*
 * The homepage's opening: one browser window with the page's heading in it, and
 * our extension in use. It is added from the store, the loose extensions fly
 * into its grid, get their results, are paused with one click while a bank and
 * a shop are open, and are turned back on. A short note beside the window says
 * what is going on. A line like the one down the page joins it to the thing.
 *
 * The popup is drawn after packages/extension: change both together. HeroLoop
 * says which step is on, and the CSS what it looks like.
 */

/** What we are, above and under the heading, set like the sections below. */
const LABEL = "Free for Chrome";
const LINE = "Manage them in one place, with security built in.";
/** What each step says, and where its line ends in the window, which is 760 by 440. The notes sit level with 230. */
const NOTES = [
  { id: "add", to: 740, y: 90, title: "Add it to Chrome", text: "Free, without an account." },
  { id: "tidy", to: 746, y: 230, title: "All in one place", text: "Every extension you have." },
  { id: "check", to: 718, y: 230, title: "Security check", text: "See which ones need a look." },
  { id: "pause", to: 740, y: 115, title: "Pause all", text: "Everything off with one click." },
  { id: "site", to: 732, y: 344, title: "Bank and shop", text: "With your extensions asleep." },
  { id: "resume", to: 740, y: 115, title: "Resume", text: "Back to how you had it." },
] as const;

/** From the note to the thing, turning the corners like the page's line. */
const line = (to: number, y: number) => {
  if (y === 230) return `M806 230H${to}`;
  const turn = y < 230 ? -12 : 12;
  return `M806 230H796Q784 230 784 ${230 + turn}V${y - turn}Q784 ${y} 772 ${y}H${to}`;
};

/** What Chrome asks before it adds us, as in our manifest. */
const PERMISSIONS = [
  { icon: "list", text: "Manage your apps, extensions, and themes" },
  { icon: "network", text: "Read and change your data on extensionshield.com" },
] as const;

/** The two private pages, opened once the extensions are off. */
const SITES = [
  { id: "bank", tab: "Banking", icon: "M3.5 20h17M5.5 17V10m4.3 7V10m4.4 7V10m4.3 7V10M3.5 8 12 3.5 20.5 8Z", url: "bank.example", title: "Your bank", field: "Password", typed: ["••••", "••••"], button: "Sign in", done: "Signed in" },
  { id: "shop", tab: "Shopping", icon: "M6 8.5h12l1 12H5ZM9 11V7a3 3 0 0 1 6 0v4", url: "shop.example/checkout", title: "Checkout", field: "Card number", typed: ["••••", "••••", "••••", "1234"], button: "Pay", done: "Paid" },
] as const;

/** More made-up extensions, so the grid looks like a real browser's. */
const OTHERS = ["Password vault", "Grammar helper"];

/** Where each one lies in the pile, as a part of the popup's size, and its tilt in degrees. */
const PILE = [
  [0.13, 0.42, -16], [0.46, 0.37, 10], [0.8, 0.44, -9],
  [0.27, 0.72, 12], [0.58, 0.68, -13], [0.88, 0.76, 9],
] as const;

/** The popup shows what needs attention first. */
const ORDER = { block: 0, review: 1, allow: 2 } as const;

type Vars = CSSProperties & Record<`--${string}`, string | number>;

const Logo = ({ className }: { className?: string }) => (
  // eslint-disable-next-line @next/next/no-img-element -- a small static SVG
  <img className={className} src="/_web/extension-shield-logo.svg" alt="" width={56} height={56} />
);

/** An extension with a face: awake while it is loose, asleep while it is paused. */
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
    .map((e) => ({ name: shortName(e.name), tone: e.tone, label: e.verdictLabel }));
  const allowed = own.find((e) => e.tone === "allow")?.label ?? "Allowed";
  const all = [...own, ...OTHERS.map((name) => ({ name, tone: "allow" as const, label: allowed }))];

  return (
    <figure className={s.figure}>
      <HeroLoop>
        <div className={s.frame}>
          <div className={s.window}>
            <div className={s.toolbar} aria-hidden="true">
              <span className={s.dots}><i /><i /><i /></span>
              <span className={s.address}><Icon name="lock" size={11} /><span className={s.urls}>
                <span>chromewebstore.google.com/detail/extension-shield</span>
                {SITES.map((e) => <span key={e.id} data-site={e.id}>{e.url}</span>)}
              </span></span>
              <Logo className={s.pin} />
            </div>

            <div className={s.listing} aria-hidden="true">
              <Logo className={s.appIcon} />
              <span className={s.appName}><strong>ExtensionShield</strong><span>extensionshield.com</span></span>
              <span className={s.add}><span>Add to Chrome</span><span><Icon name="check" size={15} />Added</span></span>
            </div>

            <div className={s.words}>
              <p className={x.kicker}>{LABEL}</p>
              <h1 id="home-title" className={x.title}>{headline}</h1>
              <p className={x.lead}>{LINE}</p>
              <p className={s.kinds} aria-hidden="true">
                {SITES.map((e) => <span key={e.id} data-site={e.id}><svg aria-hidden="true" viewBox="0 0 24 24"><path d={e.icon} /></svg>{e.tab}</span>)}
              </p>
            </div>

            <div className={s.stage} aria-hidden="true">
              <p className={s.bars}><i /><i /><i /><i /><i /></p>

              <div className={s.page}>
                {SITES.map((e) => (
                  <div key={e.id} className={s.form} data-site={e.id}>
                    <p className={s.formHead}><span><svg aria-hidden="true" viewBox="0 0 24 24"><path d={e.icon} /></svg></span><b>{e.title}</b></p>
                    <p className={s.field}>{e.field}<span>{e.typed.map((d, i) => <i key={i} style={{ "--i": i } as Vars}>{d}</i>)}</span></p>
                    <p className={s.go}><span>{e.button}</span><span><Icon name="check" size={15} />{e.done}</span></p>
                  </div>
                ))}
                <p className={s.asleep}>
                  {all.map((e, i) => <span key={e.name} style={{ "--i": i } as Vars}><Face name={e.name} look={0} asleep /></span>)}
                </p>
              </div>

              <div className={s.popup}>
                <p className={s.head}>
                  <Logo />
                  <b>ExtensionShield</b>
                  <svg aria-hidden="true" viewBox="0 0 24 24"><path d="M5 7h14M5 12h14M5 17h14" /></svg>
                  <svg aria-hidden="true" viewBox="0 0 24 24" data-on=""><path d="M5 5h5v5H5zM14 5h5v5h-5zM5 14h5v5H5zM14 14h5v5h-5z" /></svg>
                  <svg aria-hidden="true" viewBox="0 0 24 24"><path d="M19.5 14.2A8 8 0 0 1 9.8 4.5a8 8 0 1 0 9.7 9.7Z" /></svg>
                  <svg aria-hidden="true" viewBox="0 0 24 24"><path d="M10.5 17.5a7 7 0 1 0 0-14 7 7 0 0 0 0 14Zm5-2 5 5" /></svg>
                </p>
                <p className={s.tabs}>
                  <span className={s.everyday}>Everyday</span>
                  <span className={s.privacy}>Privacy</span>
                  <span className={s.pause}>
                    <span><i />Pause all</span>
                    <span><svg aria-hidden="true" viewBox="0 0 24 24"><path d="M8 5.5v13l11-6.5Z" /></svg>Resume</span>
                  </span>
                </p>
                <p className={s.says}><b>All paused</b></p>
              </div>

              <ul className={s.grid}>
                {all.map((e, i) => {
                  const [fx, fy, tilt] = PILE[i]!;
                  return (
                    <li
                      key={e.name}
                      data-tone={e.tone}
                        style={{ "--i": i, "--fx": fx, "--fy": fy, "--tilt": `${tilt}deg`, "--col": i % 3, "--row": Math.floor(i / 3) } as Vars}
                    >
                      <div className={s.card}>
                        <span className={s.switch}><i /></span>
                        <span className={s.name}>{e.name}</span>
                        <span className={s.pill} data-tone={e.tone}>{e.label}</span>
                      </div>
                      <span className={s.icon}><span><AppIcon name={e.name} /><Face name={e.name} look={i % 3 - 1} /></span></span>
                    </li>
                  );
                })}
              </ul>
            </div>

            <div className={s.dialog} aria-hidden="true">
              <p className={s.dialogHead}><Logo />Add “ExtensionShield”?</p>
              <p>It can:</p>
              {PERMISSIONS.map((e) => <p key={e.text} className={s.permission}><Icon name={e.icon} size={14} />{e.text}</p>)}
              <p className={s.buttons}><span>Cancel</span><span>Add extension</span></p>
            </div>

            <svg className={s.cursor} aria-hidden="true" viewBox="0 0 16 22"><path d="M1 1v17l4.6-4.2 3 6.6 3.1-1.4-3-6.4H15Z" /></svg>
          </div>
          <svg className={s.guard} aria-hidden="true"><rect width="100%" height="100%" pathLength={1} /></svg>
        </div>

        <svg className={s.lines} viewBox="0 0 760 440" aria-hidden="true">
          {NOTES.map((n) => (
            <g key={n.id} data-note={n.id}>
              <path d={line(n.to, n.y)} pathLength={1} />
              <g><circle cx={n.to} cy={n.y} r="6.5" /><circle cx={n.to} cy={n.y} r="5" /><circle cx={n.to} cy={n.y} r="3" /></g>
            </g>
          ))}
        </svg>
        <ul className={s.notes}>
          {NOTES.map((n) => <li key={n.id} data-note={n.id}><b>{n.title}</b><span>{n.text}</span></li>)}
        </ul>
      </HeroLoop>

      <figcaption className="visually-hidden">
        {`${note} ExtensionShield is added to Chrome, and the other extensions are sorted into its window, each with a switch and a result. They are made up. `}
        {all.map((e) => `${e.name}: ${e.label}. `).join("")}
        {`Pause all turns every one off with one click while a bank and a shop are open. Resume turns them back on.`}
      </figcaption>
    </figure>
  );
}
