import type { SectionIntro } from "@/content/contract";
import x from "./Section.module.css";

/** How a section opens. The words come from Drupal. */
export function SectionHead({ id, intro }: { id: string; intro: SectionIntro }) {
  return (
    <>
      <p className={x.kicker} data-stop="on">{intro.label}</p>
      <h2 id={id} className={x.title}>{intro.heading}</h2>
      {intro.text && <p className={x.lead}>{intro.text}</p>}
    </>
  );
}
