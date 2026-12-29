import type { SectionIntro } from "@/content/contract";
import { ManagerDemo } from "./ManagerDemo";
import { SectionHead } from "./SectionHead";
import type { ExampleScan } from "./examples";
import s from "./CheckViews.module.css";

/**
 * Our Chrome extension: every installed extension in one window. The empty
 * spans keep links to the sections this one replaced working.
 */
export function CheckViews({ intro, examples, note }: { intro: SectionIntro; examples: readonly ExampleScan[]; note: string }) {
  return (
    <section id="what-we-check" className={s.section} aria-labelledby="check-heading">
      <span id="chrome-extension" />
      <span id="the-problem" />
      <header className={s.top}>
        <div className={s.intro}>
          <SectionHead id="check-heading" intro={intro} />
        </div>
      </header>
      <ManagerDemo scans={examples} note={note} />
    </section>
  );
}
