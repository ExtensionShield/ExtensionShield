/**
 * /research/methodology. Sourced from git, not from Drupal: it describes the
 * decision code, so it changes in the same review as that code.
 *
 * DECISION_VERSION and the row ids and verdicts must match the engine:
 * DECISION_VERSION in src/extension_shield/governance/decision_refresh.py and
 * the table-mode rows in src/extension_shield/scoring/decision.py.
 * tests/methodology.test.ts fails when they drift.
 */
import type { PageContent } from "./contract";
import { CREDITS } from "./credits";
import { HOW_VERDICTS_WORK } from "./verdict-notice";

export const DECISION_VERSION = "2.10.0";

export type Verdict = "ALLOW" | "NEEDS_REVIEW" | "BLOCK";

const VERDICT_LABEL: Record<Verdict, string> = {
  ALLOW: "Allow",
  NEEDS_REVIEW: "Needs review",
  BLOCK: "Block",
};

export interface DecisionRow {
  id: `R${number}`;
  when: string;
  verdict: Verdict;
}

/** The first row that applies decides the verdict. */
export const DECISION_ROWS: readonly DecisionRow[] = [
  { id: "R1", when: "The organization's blocklist names the extension.", verdict: "BLOCK" },
  { id: "R2", when: "The organization has an exception for the extension. The report marks it as an exception.", verdict: "ALLOW" },
  { id: "R3", when: "Any dimension is at violation.", verdict: "BLOCK" },
  { id: "R4", when: "Any dimension is at concern.", verdict: "NEEDS_REVIEW" },
  { id: "R5", when: "Code coverage is not complete in any dimension.", verdict: "NEEDS_REVIEW" },
  { id: "R6", when: "Otherwise. Limited to the checks performed.", verdict: "ALLOW" },
];

const ENGINE = "https://github.com/ExtensionShield/ExtensionShield/blob/master";

/** resolve() in the open-source engine: the decision table above, as code. */
export const DECISION_CODE_URL = `${ENGINE}/src/extension_shield/scoring/decision.py`;

export const METHODOLOGY: PageContent = {
  path: "/research/methodology",
  title: "How we analyze extensions",
  searchTitle: "Chrome Extension Security Analysis Methodology",
  description:
    "How ExtensionShield decides Allow, Needs review or Block: findings graded by evidence in three dimensions, a six-row decision table, the code coverage an Allow requires, and what static analysis of a packaged build cannot establish.",
  eyebrow: "Methodology",
  intro: [
    "Findings from three analysis layers are graded by their evidence, and a fixed decision table turns them into a verdict.",
    "Every input is read from the packaged build and its store listing. The extension is never run.",
  ],
  dateModified: "2026-12-26",
  sections: [
    HOW_VERDICTS_WORK,
    {
      id: "worked-example",
      heading: "One verdict, step by step",
      blocks: [
        { type: "p", text: "A made-up extension whose code analysis did not run." },
        {
          type: "steps",
          items: [
            { title: "Evidence", text: "The manifest and the store listing were read. Code analysis did not run, so no JavaScript file in the package was analyzed." },
            { title: "Findings", text: "Nothing in the manifest or the listing reaches concern or violation in any dimension." },
            { title: "Assessment", text: "Security, privacy and governance each have no finding above note, but code coverage is incomplete." },
            { title: "Decision", text: "Row R5 applies: code coverage is not complete. The verdict is Needs review, and the report names that row." },
          ],
        },
        {
          type: "callout",
          variant: "note",
          text: "Missing analysis is never read as a clean result. Without complete code coverage the table cannot allow an extension.",
        },
        {
          type: "cards",
          items: [
            {
              title: "Reproduce the example",
              text: "The workflow test runs this example through the decision code.",
              href: `${ENGINE}/tests/workflow/test_coverage_review_propagation.py`,
              tag: "Test",
            },
          ],
        },
      ],
    },
    {
      id: "analysis-layers",
      heading: "Three analysis layers",
      blocks: [
        { type: "p", text: "Each layer is assessed separately and reports findings for one dimension." },
        {
          type: "cards",
          items: [
            {
              tag: "Layer 1",
              title: "Security",
              text: "Static code analysis. Semgrep runs the 37 rules bundled with ExtensionShield, matching code patterns associated with credential capture, command-and-control traffic and obfuscation. A pattern match is an indicator, not proof of conduct, and a match that shows only a read or a call is a note.",
              chips: ["Semgrep", "37 bundled rules", "Obfuscation signals"],
            },
            {
              tag: "Layer 2",
              title: "Privacy",
              text: "Deterministic checks of declared permissions, dangerous permission combinations, broad host access, and screen or tab capture, all read from the packaged manifest. This layer measures capability, not observed conduct.",
              chips: ["Declared permissions", "Permission combinations", "Host access", "Capture capability"],
            },
            {
              tag: "Layer 3",
              title: "Governance",
              text: "Terms-of-service alignment, disclosure and privacy-policy consistency, and claimed against actual behavior. The report shows the evidence, so a reader can see whether the extension does what it says.",
              chips: ["Terms of service", "Disclosure", "Claimed vs actual", "Permission audit"],
            },
          ],
        },
      ],
    },
    {
      id: "findings-to-decision",
      heading: "From findings to a decision",
      blocks: [
        {
          type: "p",
          text: "Each layer reports findings, for example a critical code pattern, a restricted permission, or code that sends data out. Every finding is graded by what supports it: a declaration in the manifest or listing, a code pattern, or a data flow traced in code. The same finding weighs more with stronger evidence.",
        },
        {
          type: "p",
          text: "Each dimension (security, privacy and governance) then takes the level of its strongest finding: violation, concern, note or nothing, together with how much of the package was analyzed for it.",
        },
      ],
    },
    {
      id: "decision-table",
      heading: "The decision table",
      blocks: [
        {
          type: "table",
          caption: `The first row that applies decides the verdict. Decision version ${DECISION_VERSION}.`,
          columns: ["Row", "When", "Verdict"],
          rows: DECISION_ROWS.map((r) => [r.id, r.when, VERDICT_LABEL[r.verdict]]),
        },
        {
          type: "p",
          text: "Organization rows apply only where the server is authorized to use an organization's policy. A store rating, user count or third-party reputation never decides a verdict; it can appear in a report as context.",
        },
        {
          type: "cards",
          items: [
            {
              title: "Read the decision code",
              text: "The table above is resolve() in the open-source engine. Each report names the row that decided it.",
              href: DECISION_CODE_URL,
              tag: "Code",
            },
          ],
        },
      ],
    },
    {
      id: "coverage",
      heading: "Code coverage",
      blocks: [
        {
          type: "p",
          text: "Complete means every JavaScript and WebAssembly file in the package was analyzed by the bundled rules, with no scan error. Anything less sends the extension to Needs review through row R5, even when no finding was raised.",
        },
        {
          type: "p",
          text: "Allow is limited to the checks performed. Network behavior and threat-intelligence reputation are not assessed.",
        },
      ],
    },
    {
      id: "blocking-findings",
      heading: "Findings that block on their own",
      blocks: [
        {
          type: "p",
          text: "A violation needs code evidence, not a declaration alone, except for the two declared capabilities that are blocked by policy. Examples: a high-confidence critical code pattern, credential interception, code loaded from outside the package, or secrets or keystrokes sent out.",
        },
        { type: "p", text: "Each report lists the deciding findings and names the gate or rule behind them." },
      ],
    },
    {
      id: "limits",
      heading: "What a verdict is not",
      blocks: [
        {
          type: "list",
          items: [
            "It is not a runtime observation. ExtensionShield never installs or runs the extension. There is no sandbox, no instrumented browser and no traffic capture. Every signal comes from the packaged files and the store listing.",
            "It does not detect trackers or personal data. There is no tracker list and no personal-data detector in the engine. URLs found in code are reported as referenced destinations, not as observed connections.",
            "It cannot tell capability from intent. A password manager and a credential stealer can declare identical permissions. Needs review means broad capability or patterns worth a human look, never proven misconduct.",
            "Coverage depends on the saved evidence. The report says when some or all of the package's code was not analyzed and manual review is required. An older report shows a verdict only when its saved evidence supports deciding it again; otherwise it asks for a rescan.",
            "Written summaries are generated separately. Where a report includes generated prose, it explains the result and never contributes to it. The verdict is deterministic and reproducible from the open-source decision code.",
            "It describes one build. Permissions and code change between versions, and a result does not carry forward to the next update.",
          ],
        },
      ],
    },
    CREDITS,
  ],
  internalLinks: [
    { label: "Scan an extension", href: "/scan" },
    { label: "Case studies", href: "/research/case-studies" },
    { label: "Research", href: "/research" },
  ],
};
