import type { SectionIntro } from "@/content/contract";
import { ReportCards } from "./ReportCards";
import { SectionHead } from "./SectionHead";
import type { ExampleScan } from "./examples";
import s from "./CheckViews.module.css";

/** What we check and what the answer can be, as three results. The section after this one shows how. */
export function Verdicts({ intro, examples, note }: { intro: SectionIntro; examples: readonly ExampleScan[]; note: string }) {
  return (
    <section id="verdicts" className={`${s.section} ${s.follows}`} aria-labelledby="verdicts-heading">
      <header className={s.top}>
        <div className={s.intro}>
          <SectionHead id="verdicts-heading" intro={intro} />
        </div>
      </header>
      <ReportCards scans={examples} note={note} />
    </section>
  );
}
