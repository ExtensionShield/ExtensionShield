import type { SectionIntro, WebSource } from "@/content/contract";
import x from "./Section.module.css";

/** How a section opens. The words come from Drupal. */
export function SectionHead({ id, intro, source }: { id: string; intro: SectionIntro; source?: WebSource }) {
  return (
    <>
      <p className={x.kicker} data-stop="on">{intro.label}</p>
      <h2 id={id} className={x.title}>{intro.heading}</h2>
      {intro.text && <p className={x.lead}>{intro.text}{source && <>{" "}<a href={source.url} rel="noopener noreferrer">{source.title}</a></>}</p>}
    </>
  );
}
