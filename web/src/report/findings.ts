/**
 * What the scan found and what it could not check, for the full report. Both
 * come from the decision record and the recorded coverage as the API serves
 * them: a level is always the engine's own, never one worked out here.
 */
import { BASIS_LABEL, type DecisionTable, type Dimension, type Level } from "./model/decisionTable";
import { toRelativeEvidencePath } from "./model/normalizeScanResult";

type Rec = Record<string, unknown>;
const rec = (v: unknown): Rec => (v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Rec) : {});
const list = (v: unknown): unknown[] => (Array.isArray(v) ? v : []);
const count = (v: unknown): number => (typeof v === "number" && Number.isInteger(v) && v > 0 ? v : 0);

type FoundLevel = Exclude<Level, "none">;

export interface Place {
  file: string;
  line: number | null;
}

export interface FindingView {
  id: string;
  /** The engine's names for what it found; never shown. */
  claims: string[];
  title: string;
  dimension: Dimension | null;
  level: FoundLevel;
  /** What the finding rests on, such as a code pattern. */
  basis: string | null;
  facts: string[];
  places: Place[];
  /** Titles of the findings this one joins. */
  joins: string[];
  /** What the code scan matched on those lines. */
  matches: string[];
}

/**
 * A note that repeats another service's opinion. It is not our finding, so it
 * is left out; were it ever to count toward a verdict, it is shown without detail.
 */
export const OUTSIDE_OPINION = "ENTERPRISE_GOV_BASELINE::R11";
const OUTSIDE_TITLE = "Another service lists risks for it";

/** The record's short facts in full sentences. A fact it does not know is shown as recorded. */
const FACT_TEXT: [RegExp, string | ((m: RegExpMatchArray) => string) | null][] = [
  [/^the store listing was read$/, null],
  [/^the listing declares no third parties$/, "The store listing names no third parties."],
  [/^the listing declares no data categories$/, "The store listing names no kinds of data it collects."],
  [/^Potential data exfiltration pattern in (\d+) finding\(s\)$/, (m) => `Code that could send data out was matched ${times(m[1])}.`],
  [/^External API calls detected in (\d+) finding\(s\)$/, (m) => `A call to an outside server was matched ${times(m[1])}.`],
  [/^Sensitive APIs detected: (.+)$/, (m) => `It asks for a sensitive part of Chrome: ${m[1]}.`],
  [/^permissions includes (.+)$/, (m) => `It asks for the permission ${m[1]}.`],
  [/^host access includes (.+)$/, (m) => `It asks for access to ${m[1]}.`],
];

const times = (n: string | undefined) => (n === "1" ? "once" : `${n} times`);

export function factText(source: string, item: string): string | null {
  for (const [pattern, text] of FACT_TEXT) {
    const m = item.match(pattern);
    if (m) return typeof text === "function" ? text(m) : text;
  }
  if (source === "manifest") return `It asks for ${item}.`;
  if (source === "store listing" && item === "privacy policy") return "The store listing has no privacy policy link.";
  return item.charAt(0).toUpperCase() + item.slice(1);
}

function place(example: string): Place {
  const m = /^(.+):(\d+)$/.exec(example);
  return { file: toRelativeEvidencePath(m?.[1] ?? example), line: m ? Number(m[2]) : null };
}

const merge = <T,>(a: T[], b: T[]): T[] => [...new Map([...a, ...b].map((x) => [JSON.stringify(x), x])).values()];

/**
 * The engine's findings, most severe first. Two rules that say the same thing
 * about the same area are one finding with the facts of both.
 */
export function buildFindings(table: DecisionTable | null, matchesAt: (p: Place) => string[] = () => []): FindingView[] {
  const out = new Map<string, FindingView>();
  const titles = new Map(table?.findings.map((f) => [f.id, f.label]));
  for (const f of table?.findings ?? []) {
    if (f.level === "none") continue;
    const outside = f.claim.endsWith(OUTSIDE_OPINION);
    if (outside && f.level === "note") continue;
    const title = outside ? OUTSIDE_TITLE : f.label;
    const facts = outside ? [] : f.facts.flatMap((x) => factText(x.source, x.item) ?? []);
    const places = f.examples.map(place);
    const joins = f.derivedFrom.flatMap((id) => titles.get(id) ?? []);
    const key = `${f.level}|${f.dimension}|${title}`;
    const seen = out.get(key);
    if (seen) {
      seen.claims.push(f.claim);
      seen.facts = merge(seen.facts, facts);
      seen.places = merge(seen.places, places);
      seen.joins = merge(seen.joins, joins);
    } else {
      out.set(key, { id: f.id, claims: [f.claim], title, dimension: f.dimension, level: f.level, basis: (f.basis && BASIS_LABEL[f.basis]) || null, facts: merge(facts, []), places: merge(places, []), joins: merge(joins, []), matches: [] });
    }
  }
  return [...out.values()].map((f) => ({ ...f, matches: [...new Set(f.places.flatMap(matchesAt))] }));
}

export interface Gap {
  title: string;
  text: string;
  files: { name: string; reason: string | null }[];
  /** Files left out of the list. */
  more: number;
}

const fileReason = (reason: unknown): string => (/time/i.test(String(reason)) ? "The code scan ran out of time." : "The code scan did not finish.");

/** What this scan could not check. A limit of the scan is never a finding about the extension. */
export function buildGaps(raw: unknown, coverageNote: string | null): Gap[] {
  const r = rec(raw);
  const coverage = rec(rec(r.sast_results).coverage);
  const gaps: Gap[] = [];
  if (coverageNote) {
    const files = new Map<string, string | null>();
    for (const x of list(coverage.skipped_files).map(rec)) if (typeof x.file === "string") files.set(toRelativeEvidencePath(x.file), fileReason(x.reason));
    for (const x of list(coverage.unanalyzed_examples)) {
      const name = toRelativeEvidencePath(x);
      if (name && !files.has(name)) files.set(name, null);
    }
    const shown = [...files].slice(0, 8).map(([name, reason]) => ({ name, reason }));
    gaps.push({
      title: "Part of the code",
      text: coverageNote,
      files: shown,
      more: shown.length ? Math.max(0, count(coverage.unanalyzed_files) - shown.length) : 0,
    });
  }
  return gaps;
}
