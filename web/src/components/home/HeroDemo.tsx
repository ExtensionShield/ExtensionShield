import type { CSSProperties } from "react";
import { Icon } from "@/components/report/Icons";
import { EXAMPLE_ICON, shortName } from "./exampleTiles";
import type { ExampleScan } from "./examples";
import s from "./HeroDemo.module.css";

/*
 * ExtensionShield being added to Chrome, then managing what is already there.
 * The cursor accepts Chrome's prompt, the shield flies to the toolbar, the
 * cursor opens it, and our popup lists the made-up extensions with their
 * results. The one that is blocked gets switched off. The popup is drawn after
 * packages/extension: change both together.
 *
 * Everything is placed in units of --u (scaled to the container in CSS), on a
 * 760 unit wide browser, or a 380 unit wide one below 640px. The places the
 * cursor and the shield go to are listed at the top of the CSS.
 *
 * The sequence is CSS animation, so it starts with the HTML and needs no
 * script, and it moves only transform and opacity (and the closing line). It
 * plays once and rests on the finished picture. It must end within five
 * seconds: anything longer needs a pause button (WCAG 2.2.2). With reduced
 * motion it is a still picture.
 */

/** When each part starts, in ms. The cursor's own steps are in the CSS and must meet press, add, open and off. */
const T = { window: 0, listing: 80, cursor: 200, press: 760, dialog: 860, add: 1590, fly: 1950, open: 2850, rows: 2920, results: 3150, off: 4220, guard: 4300 };

/** What Chrome says our extension can do: at install, and when it asks to list the others. */
const PERMISSIONS = [
  { icon: "list", text: "Manage your apps, extensions, and themes" },
  { icon: "network", text: "Read and change your data on extensionshield.com" },
] as const;

/** The popup shows what needs attention first. */
const ORDER = { block: 0, review: 1, allow: 2 } as const;

type Vars = CSSProperties & Record<`--${string}`, string | number>;
const at = (ms: number, more?: Vars): Vars => ({ "--t": `${ms}ms`, ...more });

function Logo({ className }: { className?: string }) {
  // eslint-disable-next-line @next/next/no-img-element
  return <img className={className} src="/_web/extension-shield-logo.svg" alt="" width={40} height={40} />;
}

export function HeroDemo({ scans, note }: { scans: readonly ExampleScan[]; note: string }) {
  const rows = [...scans].sort((a, b) => ORDER[a.tone] - ORDER[b.tone]);
  const off = rows.find((e) => e.tone === "block");

  return (
    <figure className={s.figure}>
      <div className={s.canvas} aria-hidden="true">
        <div className={s.window} style={at(T.window)}>
          <div className={s.toolbar}>
            <span className={s.dots}><i /><i /><i /></span>
            <span className={s.address}><Icon name="lock" size={11} /><span>chromewebstore.google.com/detail/extension-shield</span></span>
          </div>
          <div className={s.listing} style={at(T.listing)}>
            <Logo className={s.appIcon} />
            <span className={s.appName}>
              <strong>ExtensionShield</strong>
              <span>extensionshield.com</span>
            </span>
            <span className={s.add} style={at(T.press, { "--done": `${T.add + 150}ms` })}>
              <span className={s.before}>Add to Chrome</span>
              <span className={s.after}><Icon name="check" size={15} />Added</span>
            </span>
            <span className={s.bars}><i /><i /><i /><i /><i /></span>
          </div>
          <div className={s.scrim} style={at(T.dialog)} />
        </div>

        <svg className={s.guard} aria-hidden="true">
          <rect width="100%" height="100%" pathLength={1} style={at(T.guard)} />
        </svg>

        <div className={s.dialog} style={at(T.dialog)}>
          <div className={s.dialogHead}>
            <Logo />
            <p>Add “ExtensionShield”?</p>
          </div>
          <p className={s.canDo}>It can:</p>
          {PERMISSIONS.map((p) => (
            <p key={p.text} className={s.permission}><Icon name={p.icon} size={15} /><span>{p.text}</span></p>
          ))}
          <p className={s.buttons}>
            <span className={s.cancel}>Cancel</span>
            <span className={s.confirm} style={at(T.add, { "--done": `${T.add + 40}ms` })}>
              <span className={s.before}>Add extension</span>
              <span className={s.after}><Icon name="check" size={15} />Added</span>
            </span>
          </p>
        </div>

        <span className={s.pin} style={at(T.fly, { "--open": `${T.open - 60}ms` })}><span><Logo /></span></span>

        <div className={s.popup} style={at(T.open)}>
          <p className={s.popupHead}><Logo />ExtensionShield</p>
          <p className={s.tabs}><span data-on="">Everyday</span><span>Privacy</span><span className={s.pauseAll}><i />Pause all</span></p>
          <ul>
            {rows.map((e, i) => (
              <li key={e.id} data-off={e === off || undefined} style={at(T.rows + i * 50, { "--r": `${T.results + i * 110}ms`, "--off": `${T.off}ms` })}>
                <span className={s.rowIcon}><Icon name={EXAMPLE_ICON[e.id] ?? "file"} size={16} /></span>
                <span className={s.rowText}>
                  <span className={s.rowName}>{shortName(e.name)}</span>
                  <span className={s.pill} data-tone={e.tone}>{e.verdictLabel}</span>
                </span>
                <span className={s.switch}><i /></span>
              </li>
            ))}
          </ul>
        </div>

        <svg className={s.cursor} viewBox="0 0 16 22" aria-hidden="true" style={at(T.cursor)}>
          <path d="M1 1v17l4.6-4.2 3 6.6 3.1-1.4-3-6.4H15Z" />
        </svg>
      </div>

      <figcaption className={s.srOnly}>
        {`${note} ExtensionShield is added to Chrome and opens from the toolbar. It lists the four other extensions in one place, each with a switch and a result. They are made up. `}
        {rows.map((e) => `${shortName(e.name)}: ${e.verdictLabel}. `).join("")}
        {off && `${shortName(off.name)} is switched off.`}
      </figcaption>
    </figure>
  );
}
