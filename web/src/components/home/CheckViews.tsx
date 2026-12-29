import type { SectionIntro, WebSource } from "@/content/contract";
import { ManagerDemo } from "./ManagerDemo";
import { SectionHead } from "./SectionHead";
import type { ExampleScan } from "./examples";
import s from "./CheckViews.module.css";

/**
 * Our Chrome extension: every installed extension in one window. The empty
 * spans keep links to the sections this one replaced working.
 */
export function CheckViews({ intro, source, examples, note }: { intro: SectionIntro; source: WebSource; examples: readonly ExampleScan[]; note: string }) {
  return (
    <section id="what-we-check" className={s.section} aria-labelledby="check-heading">
      <span id="chrome-extension" />
      <span id="the-problem" />
      <header className={s.top}>
        <div className={s.intro}>
          <SectionHead id="check-heading" intro={intro} source={source} />
        </div>
      </header>
      <ManagerDemo scans={examples} note={note} />
    </section>
  );
}
