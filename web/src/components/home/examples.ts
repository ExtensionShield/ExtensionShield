import "server-only";
import { readDecisionTable, type Coverage, type Dimension, type Level, type Verdict } from "@/report/model/decisionTable";
import { buildReportLead } from "@/report/model/reportLead";
import { LAYER_TEXT } from "@/report/layerText";

/**
 * Made-up extensions for the homepage illustrations.
 *
 * Each one is a scan record in the shape the scan API serves, decided by the
 * published table (rows R3 to R6): a violation blocks, a concern needs review,
 * incomplete coverage needs review, otherwise allowed. The words shown on the
 * homepage come from the report's own model (buildReportLead), so an example
 * reads exactly as a real report of the same record would.
 * tests/home-examples.test.ts checks every record against the table.
 */

export type Tone = "allow" | "review" | "block";

/** What a fact on the homepage is: access it asks for, code we found, or a store listing fact. */
export type FactKind = "reach" | "code" | "listing";

export interface ExampleFact {
  kind: FactKind;
  text: string;
  /** file:line for code, the manifest value for access. */
  detail: string | null;
}

export interface ExampleLayer {
  dimension: Dimension;
  name: string;
  question: string;
  level: Level;
  /** The report tile's level wording, such as "Nothing found" or "No findings in analyzed files". */
  levelLabel: string;
  tone: Tone | "neutral";
  coverage: Coverage;
  coverageLabel: string | null;
  deciding: boolean;
  facts: ExampleFact[];
}

export interface ExampleScan {
  id: string;
  name: string;
  url: string;
  verdict: Verdict;
  verdictLabel: string;
  tone: Tone;
  row: string;
  /** The report's sentence for the deciding row. */
  sentence: string;
  /** Who decided: a layer, coverage, or nothing found. */
  decidedBy: string;
  /** The report's sentence when part of the code was not analyzed. */
  coverageNote: string | null;
  /** Code files in the package, and how many were not analyzed. */
  files: { total: number; unanalyzed: number };
  layers: [ExampleLayer, ExampleLayer, ExampleLayer];
  /** Text equivalent of the illustration. */
  summary: string;
}

/** One scan record, as the API serves it. Exported for the table checks in the tests. */
export interface ExampleRecord {
  id: string;
  name: string;
  final_verdict: Verdict;
  code_coverage: { code_files: number; unanalyzed_files: number };
  decision_table: {
    authoritative: true;
    verdict: Verdict;
    deciding_row: "R3" | "R4" | "R5" | "R6";
    assessments: { dimension: Dimension; level: Level; coverage: "complete" | "partial"; deciding: string[]; missing: string[] }[];
    findings: {
      id: string;
      claim: string;
      dimension: Dimension;
      level: Level;
      basis: "declared" | "static_indicator";
      grant: boolean;
      examples: string[];
      facts: { source: "manifest" | "store listing"; item: string }[];
    }[];
  };
}

const complete = (dimension: Dimension, level: Level = "none", deciding: string[] = []) => ({
  dimension,
  level,
  coverage: "complete" as const,
  deciding,
  missing: [],
});

/*
 * Broad site access with no privacy policy is two of the three exposure
 * factors, so privacy is at concern (claim undisclosed_data_exposure); the two
 * facts on their own are notes.
 */
const exposure = (id: string) => [
  {
    id: `${id}-exposure`,
    claim: "undisclosed_data_exposure",
    dimension: "privacy" as const,
    level: "concern" as const,
    basis: "declared" as const,
    grant: true,
    examples: [],
    facts: [
      { source: "manifest" as const, item: "broad host access" },
      { source: "store listing" as const, item: "privacy policy" },
    ],
  },
  {
    id: `${id}-access`,
    claim: "network_permission",
    dimension: "privacy" as const,
    level: "note" as const,
    basis: "declared" as const,
    grant: false,
    examples: [],
    facts: [{ source: "manifest" as const, item: "broad host access" }],
  },
  {
    id: `${id}-policy`,
    claim: "no_privacy_policy",
    dimension: "privacy" as const,
    level: "note" as const,
    basis: "declared" as const,
    grant: false,
    examples: [],
    facts: [{ source: "store listing" as const, item: "privacy policy" }],
  },
];

export const EXAMPLE_RECORDS: readonly ExampleRecord[] = [
  {
    id: "example-pdf-tool",
    name: "Example PDF tool",
    final_verdict: "NEEDS_REVIEW",
    code_coverage: { code_files: 38, unanalyzed_files: 0 },
    decision_table: {
      authoritative: true,
      verdict: "NEEDS_REVIEW",
      deciding_row: "R4",
      assessments: [complete("security"), complete("privacy", "concern", ["pdf-exposure"]), complete("governance")],
      findings: exposure("pdf"),
    },
  },
  {
    id: "example-tab-manager",
    name: "Example tab manager",
    final_verdict: "ALLOW",
    code_coverage: { code_files: 21, unanalyzed_files: 0 },
    decision_table: {
      authoritative: true,
      verdict: "ALLOW",
      deciding_row: "R6",
      assessments: [complete("security"), complete("privacy"), complete("governance")],
      findings: [],
    },
  },
  {
    id: "example-new-tab-page",
    name: "Example new tab page",
    final_verdict: "BLOCK",
    code_coverage: { code_files: 54, unanalyzed_files: 0 },
    decision_table: {
      authoritative: true,
      verdict: "BLOCK",
      deciding_row: "R3",
      assessments: [
        complete("security"),
        complete("privacy", "concern", ["tab-exposure"]),
        complete("governance", "violation", ["tab-keys-sent"]),
      ],
      findings: [
        {
          id: "tab-keys-sent",
          claim: "keystrokes_sent_out",
          dimension: "governance",
          level: "violation",
          basis: "static_indicator",
          grant: true,
          examples: ["background.js:118"],
          facts: [],
        },
        {
          id: "tab-keys",
          claim: "key_capture",
          dimension: "governance",
          level: "concern",
          basis: "static_indicator",
          grant: false,
          examples: ["background.js:96"],
          facts: [],
        },
        {
          id: "tab-send",
          claim: "network_send",
          dimension: "governance",
          level: "concern",
          basis: "static_indicator",
          grant: false,
          examples: ["background.js:118"],
          facts: [],
        },
        ...exposure("tab"),
      ],
    },
  },
  {
    id: "example-coupon-finder",
    name: "Example coupon finder",
    final_verdict: "NEEDS_REVIEW",
    code_coverage: { code_files: 41, unanalyzed_files: 3 },
    decision_table: {
      authoritative: true,
      verdict: "NEEDS_REVIEW",
      deciding_row: "R5",
      // Policy version 0 asks the same coverage of every dimension.
      assessments: (["security", "privacy", "governance"] as const).map((dimension) => ({
        dimension,
        level: "none" as const,
        coverage: "partial" as const,
        deciding: [],
        missing: ["SAST coverage was partial: 3 of 41 code units were not analyzed"],
      })),
      findings: [],
    },
  },
];

const TONE: Record<Verdict, Tone> = { ALLOW: "allow", NEEDS_REVIEW: "review", BLOCK: "block" };
const LEVEL_TONE: Record<Level, Tone> = { none: "allow", note: "allow", concern: "review", violation: "block" };

/** Plain words for the facts the engine records. */
const REACH: Record<string, string> = { "broad host access": "Every website you open" };
const LISTING: Record<string, string> = { "privacy policy": "No privacy policy" };

function toScan(record: ExampleRecord): ExampleScan {
  const lead = buildReportLead(record);
  const table = readDecisionTable(record);
  if (lead.state !== "assessed" || !table || !lead.verdict || !lead.row || !lead.sentence) {
    throw new Error(`${record.id}: not an assessed record`);
  }
  const layers = lead.tiles.map((tile): ExampleLayer => {
    // The findings at the layer's level are the ones that set it.
    const level = tile.level ?? "none";
    const shown = level === "none" ? [] : table.findings.filter((f) => f.dimension === tile.dimension && f.level === level);
    const facts: ExampleFact[] = [];
    for (const f of shown) {
      if (f.basis === "declared") {
        for (const { source, item } of f.facts) {
          facts.push(
            source === "manifest"
              ? { kind: "reach", text: REACH[item] ?? item, detail: item === "broad host access" ? "<all_urls>" : null }
              : { kind: "listing", text: LISTING[item] ?? item, detail: null },
          );
        }
      } else {
        facts.push({ kind: "code", text: f.label, detail: f.examples[0] ?? null });
      }
    }
    return {
      dimension: tile.dimension,
      ...LAYER_TEXT[tile.dimension],
      level,
      levelLabel: tile.levelLabel,
      tone: tile.tone === "neutral" ? "neutral" : LEVEL_TONE[tile.tone],
      coverage: tile.coverage ?? "none",
      coverageLabel: tile.coverageLabel,
      deciding: lead.row === "R5" ? false : tile.deciding && tile.level === maxLevel(lead.tiles),
      facts,
    };
  }) as ExampleScan["layers"];
  const decider = layers.find((l) => l.deciding);
  const decidedBy =
    lead.row === "R5" ? "Decided by coverage" : decider ? `Decided by ${decider.name}` : "Nothing found in any layer";
  return {
    id: record.id,
    name: record.name,
    url: `chromewebstore.google.com/detail/${record.id}`,
    verdict: lead.verdict,
    verdictLabel: lead.verdictLabel,
    tone: TONE[lead.verdict],
    row: lead.row,
    sentence: lead.sentence,
    decidedBy,
    coverageNote: lead.coverageNote,
    files: { total: record.code_coverage.code_files, unanalyzed: record.code_coverage.unanalyzed_files },
    layers,
    summary: `${record.name}: ${lead.verdictLabel}. ${lead.sentence}`,
  };
}

const RANK: Record<Level, number> = { none: 0, note: 1, concern: 2, violation: 3 };
function maxLevel(tiles: { level: Level | null }[]): Level {
  return tiles.reduce<Level>((top, t) => (t.level && RANK[t.level] > RANK[top] ? t.level : top), "none");
}

export const EXAMPLES: readonly ExampleScan[] = EXAMPLE_RECORDS.map(toScan);

const heroScan = EXAMPLES.find((e) => e.id === "example-pdf-tool");
if (!heroScan) throw new Error("The hero example is missing");

/** The hero's extension, with the warning Chrome shows for broad site access. */
export const HERO_EXAMPLE = {
  scan: heroScan,
  developer: "Example Dev",
  warning: "Read and change all your data on all websites",
};
