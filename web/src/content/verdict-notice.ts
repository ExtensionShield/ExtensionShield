/**
 * How the site explains "Needs review": the banner on the scan and report
 * pages, the note beside a Needs review verdict, and the methodology section
 * both link to. Kept in git, next to the methodology, because it describes how
 * the scanner decides.
 *
 * To retire the banner, set VERDICT_BANNER.show to false. The note and the
 * section can stay.
 */
import type { Section } from "./contract";

const SECTION_ID = "how-our-verdicts-work";

export const VERDICTS_HREF = `/research/methodology#${SECTION_ID}`;

export const VERDICT_BANNER = {
  show: true,
  text: "We’re cautious by design. When we’re not sure, we say “Needs review”, and we’re working to make our verdicts more precise.",
  link: "What does that mean?",
};

export const NEEDS_REVIEW_NOTE = {
  lead: "When we’re not sure, we say Needs review.",
  text: "We’d rather be careful than guess with your safety. It doesn’t mean this extension is harmful, and it doesn’t mean it’s safe. It means it deserves a closer look.",
  link: "How our verdicts work",
};

export const HOW_VERDICTS_WORK: Section = {
  id: SECTION_ID,
  heading: "How our verdicts work",
  blocks: [
    {
      type: "p",
      text: "When we’re not sure, we say Needs review. We would rather ask for a second look than call something safe without proof.",
    },
    {
      type: "p",
      text: "Needs review means we found something a person should look at, or we couldn’t check everything. It doesn’t mean the extension is harmful, and it doesn’t mean it’s safe.",
    },
    {
      type: "p",
      text: "We currently give this result often. We’re improving our checks so that Needs review appears only when there’s a clear reason.",
    },
  ],
};
