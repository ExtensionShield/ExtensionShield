/**
 * The one public credit to ThreatXtension, shown on /open-source and
 * /research/methodology. It lives in git, not in Drupal, so it changes in the
 * same review as docs/NOTICE, which lists what still comes from that project.
 * Keep the two consistent: ExtensionShield began from ThreatXtension, and
 * some of its code is still in use.
 */
import type { Section } from "./contract";

export const UPSTREAM_URL = "https://github.com/barvhaim/ThreatXtension";
export const NOTICE_URL = "https://github.com/ExtensionShield/ExtensionShield/blob/master/docs/NOTICE";

export const CREDITS: Section = {
  id: "credits",
  heading: "Credits",
  blocks: [
    {
      type: "rich",
      content: [
        {
          tag: "p",
          children: [
            "ExtensionShield began from ",
            { tag: "a", href: UPSTREAM_URL, children: ["ThreatXtension"] },
            ", an MIT-licensed open-source extension analyzer that inspired our early scanner. Most of that code has since been replaced and the decision table behind every verdict is our own; the parts still in use are listed with their license in our ",
            { tag: "a", href: NOTICE_URL, children: ["NOTICE file"] },
            ".",
          ],
        },
      ],
    },
  ],
};
