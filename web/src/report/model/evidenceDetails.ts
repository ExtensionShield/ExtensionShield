/**
 * "Evidence and technical details": what the scan read and what each of its
 * parts recorded, as rows for the full report. Every row is a value from the
 * API's answer. Nothing here is rated: a mark or a level is the scanner's own.
 */
import { buildGaps, factText, OUTSIDE_OPINION, type FindingView, type Place } from "../findings";
import { toRelativeEvidencePath } from "./normalizeScanResult";

type Rec = Record<string, unknown>;

const LOCAL_PATH_RE = /(?:\/Users\/|\/home\/|\b[A-Za-z]:\/(?!\/)|extensions_storage\/|extracted_[^/\s]+\/)\S+/g;

const isRec = (v: unknown): v is Rec => v !== null && typeof v === "object" && !Array.isArray(v);
const rec = (v: unknown): Rec => (isRec(v) ? v : {});
const text = (v: unknown): string | null => (typeof v === "string" && v.trim() ? v.trim() : null);
const count = (v: unknown): number | null => (typeof v === "number" && Number.isInteger(v) && v >= 0 ? v : null);
const names = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string" && x !== "") : []);
const files = (v: unknown): string[] => names(v).map(toRelativeEvidencePath).filter(Boolean);

function asArray(value: unknown): unknown[] {
  if (!value) return [];
  return Array.isArray(value) ? value : [value];
}

function cleanText(value: unknown): string {
  if (value === null || value === undefined) return "";
  return String(value).replace(LOCAL_PATH_RE, (match) => toRelativeEvidencePath(match));
}

function compactList(items: unknown, limit = 12): string {
  const clean = asArray(items).map(cleanText).filter(Boolean);
  if (!clean.length) return "Not declared";
  const head = clean.slice(0, limit).join(", ");
  const extra = clean.length > limit ? ` +${clean.length - limit} more` : "";
  return `${head}${extra}`;
}

const PERMISSION_EXPLANATION: Record<string, string> = {
  tabs: "See the address and title of your open tabs.",
  storage: "Keep its own data on your computer.",
  cookies: "Read and change cookies on the sites it can reach.",
  webnavigation: "See which pages you go to.",
  webrequest: "See the network requests your browser makes.",
  webrequestblocking: "Block or change network requests.",
  scripting: "Run scripts in the pages it can reach.",
  activetab: "Use the current tab after you click the extension.",
  tabcapture: "Capture the sound or picture of a tab.",
  desktopcapture: "Ask to record a screen, window or tab.",
  debugger: "Attach Chrome’s developer tools to a page and control it.",
  history: "Read and change your browsing history.",
  downloads: "Start and manage downloads.",
  identity: "Ask Chrome for your sign-in, such as a Google account.",
  declarativenetrequest: "Block or change network requests by set rules.",
  declarativenetrequestwithhostaccess: "Block or change requests on the sites it can reach.",
  idle: "See when you are away from the computer.",
  unlimitedstorage: "Keep more data than the usual limit.",
  notifications: "Show notifications.",
  alarms: "Run its code at set times.",
  contextmenus: "Add items to the right-click menu.",
  topsites: "See the sites you visit most.",
  bookmarks: "Read and change your bookmarks.",
  management: "See and manage your other extensions.",
  nativemessaging: "Talk to a program installed on your computer.",
  proxy: "Change your proxy settings.",
  clipboardread: "Read what you copy and paste.",
  clipboardwrite: "Change what you copy and paste.",
  geolocation: "See where you are.",
  sidepanel: "Show a panel beside the page.",
  offscreen: "Use a hidden page for work in the background.",
  sessions: "See and restore recently closed tabs and windows.",
  tabgroups: "Read and change your tab groups.",
};

const isBroadHost = (name: string) => name.includes("<all_urls>") || name.includes("*://*/*");

/** What the permission allows, in a sentence, or null for one without a text. */
function permissionExplanation(name: string, type: PermissionRow["type"]): string | null {
  if (type === "Site access") return isBroadHost(name) ? "Read and change the pages you visit, on any site." : "Read and change pages at this address.";
  return PERMISSION_EXPLANATION[name.toLowerCase()] ?? null;
}

export interface PermissionRow {
  id: string;
  name: string;
  type: "Permission" | "Site access";
  /** Asked for when it is installed, or only later. */
  when: "On install" | "Optional";
  /** How the scanner marked it, if it did. */
  mark: "Sensitive" | "Broad access" | null;
  why: string | null;
}
export interface ManifestRow { id: string; label: string; value: string }
export interface CodeRow {
  id: string;
  title: string;
  text: string | null;
  matches: number;
  files: { name: string; lines: number[] }[];
}
export interface NetworkRow { id: string; target: string; kind: string; status: "Declared" | "Matched" | "Recorded" | "Not done yet"; evidence: string }
export interface RuleRow { id: string; title: string; book: string; status: "Blocks it" | "Needs a human review" | "Good to know" | "Not evaluated"; facts: string[] }
export interface CoverageRow { id: string; name: string; what: string; status: "Complete" | "Partial" | "Read" | "Not read" | "Not run" | "Did not finish" | "Not done yet"; detail: string; files: { name: string; reason: string | null }[] }

export interface EvidenceDetails {
  permissions: PermissionRow[];
  manifest: ManifestRow[];
  code: CodeRow[];
  network: NetworkRow[];
  rules: RuleRow[];
  /** Titles of the rules that were checked and did not match. */
  unmatchedRules: string[];
  coverage: CoverageRow[];
}

function buildPermissionsRows(raw: Rec): PermissionRow[] {
  const manifest = getManifest(raw);
  const marks = rec(rec(rec(raw.governance_bundle).signal_pack).permissions);
  const sensitive = new Set(names(marks.high_risk_permissions));
  const broad = new Set(names(marks.broad_host_patterns));
  const row = (type: PermissionRow["type"], when: PermissionRow["when"]) => (name: string): PermissionRow => ({
    id: `${type}:${when}:${name}`,
    name: cleanText(name),
    type,
    when,
    mark: broad.has(name) ? "Broad access" : sensitive.has(name) ? "Sensitive" : null,
    why: permissionExplanation(name, type),
  });
  // Older manifests (version 2) list site access among the permissions.
  const isSite = (name: string) => name === "<all_urls>" || name.includes("://");
  const split = (list: string[], when: PermissionRow["when"]) => [
    ...list.filter((n) => !isSite(n)).map(row("Permission", when)),
    ...list.filter(isSite).map(row("Site access", when)),
  ];
  const rows = [
    ...split([...names(manifest.permissions), ...names(manifest.host_permissions)], "On install"),
    ...split([...names(manifest.optional_permissions), ...names(manifest.optional_host_permissions)], "Optional"),
  ];
  // What the scanner marked comes first, then what is asked for on install, then the optional ones.
  const unique = [...new Map(rows.map((r) => [r.id, r])).values()];
  return [...unique.filter((r) => r.mark === "Broad access"), ...unique.filter((r) => r.mark === "Sensitive"), ...unique.filter((r) => !r.mark)];
}

function getManifest(raw: Rec): Rec {
  const bundle = rec(raw.governance_bundle);
  return rec(raw.manifest || rec(bundle.facts).manifest || rec(bundle.signal_pack).manifest);
}

function buildManifestRows(raw: Rec): ManifestRow[] {
  const m = getManifest(raw);
  if (!Object.keys(m).length) return [];
  const json = (v: unknown) => (v ? cleanText(typeof v === "string" ? v : JSON.stringify(v)) : null);
  const list = (v: unknown) => (names(v).length ? compactList(names(v)) : null);
  const background = rec(m.background);
  const scripts = asArray(m.content_scripts).map(rec).map((c) => `${compactList([...names(c.js), ...names(c.css)])} on ${compactList(c.matches)}`);
  const resources = asArray(m.web_accessible_resources).flatMap((r) => (isRec(r) ? names(r.resources) : names([r])));
  const rows: [string, string, string | null][] = [
    ["version", "Extension version", text(m.version)],
    ["manifest-version", "Manifest version", m.manifest_version ? `Version ${String(m.manifest_version)}` : null],
    ["background", "Runs in the background", text(background.service_worker) ?? text(background.page) ?? list(background.scripts)],
    ["content-scripts", "Scripts it adds to pages", scripts.length ? scripts.join("; ") : null],
    ["web-accessible", "Files pages can open", list([...new Set(resources)])],
    ["externally-connectable", "Who can talk to it", json(m.externally_connectable)],
    ["csp", "Content security policy", json(m.content_security_policy)],
    ["overrides", "Chrome pages it replaces", json(m.chrome_url_overrides)],
    ["settings", "Chrome settings it changes", json(m.chrome_settings_overrides)],
    ["update-url", "Updates come from", text(m.update_url)],
  ];
  return rows.map(([id, label, value]) => ({ id, label, value: value ?? NOT_DECLARED }));
}

export const NOT_DECLARED = "Not declared";

interface Match { title: string; text: string | null; place: Place }

/** The code scan's matches. Our rule names and the code itself are left out: a match is told by the rule's description. */
function codeMatches(raw: Rec): Match[] {
  return Object.entries(rec(rec(raw.sast_results).sast_findings)).flatMap(([file, found]) =>
    asArray(found).map(rec).map((f): Match => {
      const extra = rec(f.extra);
      const message = text(extra.message);
      const described = text(rec(extra.metadata).description);
      // Without a description the message's first sentence is the title, and the rest its text.
      const [first, ...rest] = message?.split(/\.\s+/) ?? [];
      return { title: described ?? first ?? "Known code pattern", text: described ? message : rest.join(". ") || null, place: { file: toRelativeEvidencePath(file), line: count(rec(f.start).line) } };
    }),
  );
}

function buildCodeRows(matches: Match[]): CodeRow[] {
  const rows = new Map<string, CodeRow>();
  for (const m of matches) {
    const id = `${m.title}|${m.text}`;
    const row = rows.get(id) ?? { id, title: m.title, text: m.text, matches: 0, files: [] };
    rows.set(id, row);
    row.matches += 1;
    const file = row.files.find((f) => f.name === m.place.file) ?? row.files[row.files.push({ name: m.place.file, lines: [] }) - 1]!;
    if (m.place.line !== null && !file.lines.includes(m.place.line)) file.lines.push(m.place.line);
  }
  for (const row of rows.values()) for (const f of row.files) f.lines.sort((a, b) => a - b);
  return [...rows.values()].sort((a, b) => b.matches - a.matches || a.title.localeCompare(b.title));
}

const where = (p: Place) => (p.line === null ? p.file : `${p.file} line ${p.line}`);

function buildNetworkRows(raw: Rec, permissions: PermissionRow[], findings: FindingView[]): NetworkRow[] {
  const network = rec(rec(rec(raw.governance_bundle).signal_pack).network);
  const rows: NetworkRow[] = permissions
    .filter((p) => p.type === "Site access")
    .map((p) => ({ id: p.id, target: p.name, kind: "Site access", status: "Declared", evidence: p.when === "Optional" ? "In its manifest, asked for later" : "In its manifest" }));
  for (const f of findings) {
    if (!f.claims.some((c) => c === "network_send" || c === "network_code_pattern") || !f.places.length) continue;
    rows.push({ id: f.id, target: "Code linked to sending data", kind: "Code pattern", status: "Matched", evidence: [f.places.map(where).join(", "), f.matches.join(", ")].filter(Boolean).join(". ") });
  }
  if (network.enabled === true) {
    for (const d of names(network.domains)) rows.push({ id: `domain:${d}`, target: cleanText(d), kind: "Outside address", status: "Recorded", evidence: "By the network check" });
  } else {
    rows.push({ id: "runtime", target: "Network traffic", kind: "Traffic", status: "Not done yet", evidence: "We read the files and don’t run the extension." });
  }
  return rows;
}

const RULE_BOOK: Record<string, string> = {
  CWS_LIMITED_USE: "Chrome Web Store rules",
  ENTERPRISE_GOV_BASELINE: "Our baseline",
  PROTECTED_SERVICE_AUTOMATION: "Protected government sites",
};

/** Policy rules that matched, in words, and the titles of those that did not. */
function buildRules(raw: Rec): { rules: RuleRow[]; unmatchedRules: string[] } {
  const rules = new Map<string, RuleRow>();
  const unmatched = new Set<string>();
  for (const r of asArray(rec(rec(raw.governance_bundle).rule_results).rule_results).map(rec)) {
    const title = text(r.finding);
    const id = text(r.rule_id) ?? "";
    // Another service's opinion is not one of our checks.
    if (!title || id === OUTSIDE_OPINION) continue;
    if (r.verdict === "ALLOW") {
      unmatched.add(title);
      continue;
    }
    const matched = names(r.matched);
    const status = !matched.length ? "Not evaluated" : r.advisory === true ? "Good to know" : r.verdict === "BLOCK" ? "Blocks it" : "Needs a human review";
    const facts = matched.flatMap((m) => factText("policy rule", m) ?? []);
    const key = `${title}|${status}`;
    const book = RULE_BOOK[text(r.rulepack) ?? ""] ?? "Policy rule";
    const seen = rules.get(key);
    if (seen) {
      seen.facts = [...new Set([...seen.facts, ...facts])];
      if (!seen.book.split(" · ").includes(book)) seen.book += ` · ${book}`;
    } else rules.set(key, { id: id || key, title, book, status, facts });
  }
  const order = ["Blocks it", "Needs a human review", "Not evaluated", "Good to know"];
  return {
    rules: [...rules.values()].sort((a, b) => order.indexOf(a.status) - order.indexOf(b.status)),
    unmatchedRules: [...unmatched].filter((t) => ![...rules.values()].some((r) => r.title === t)),
  };
}

const plural = (n: number, one: string) => `${n} ${n === 1 ? one : `${one}s`}`;

function buildCoverageRows(raw: Rec, coverageNote: string | null): CoverageRow[] {
  const sast = rec(raw.sast_results);
  const bundle = rec(raw.governance_bundle);
  const pack = rec(bundle.signal_pack);
  const rows: CoverageRow[] = [];

  const coverage = Object.keys(rec(sast.coverage)).length ? rec(sast.coverage) : rec(raw.code_coverage);
  const total = count(coverage.code_files);
  const missed = count(coverage.unanalyzed_files);
  if (total !== null && missed !== null && missed <= total) {
    const gap = buildGaps(raw, coverageNote).find((g) => g.title === "Part of the code");
    const partial = missed > 0 || (coverage.state ?? coverage.status) !== "complete";
    rows.push({
      id: "code", name: "Code patterns", what: "Looks for known patterns in the extension’s code.", status: partial ? "Partial" : "Complete",
      detail: `${total - missed} of ${plural(total, "code file")} analyzed.`, files: partial ? gap?.files ?? [] : [],
    });
  }

  const flow = rec(sast.flow_coverage);
  if (typeof flow.ran === "boolean") {
    const large = files(flow.too_large);
    const open = files(flow.incomplete);
    const n = count(flow.files);
    rows.push({
      id: "flow", name: "Data flow in code", what: "Follows data from where the code reads it to where it could send it.",
      status: !flow.ran ? "Not run" : flow.error ? "Did not finish" : large.length || open.length ? "Partial" : "Complete",
      detail: flow.ran && n !== null ? `${plural(n, "file")} followed.` : "",
      files: [...large.map((name) => ({ name, reason: "Too large to follow." })), ...open.map((name) => ({ name, reason: "Not finished." }))],
    });
  }

  const scrambled = rec(pack.entropy);
  const read = count(scrambled.files_analyzed);
  if (read) {
    const flagged = files(scrambled.suspected_obfuscation_files);
    rows.push({
      id: "readability", name: "Hidden code", what: "Looks for code that is scrambled so that nobody can read it.", status: "Complete",
      detail: `${plural(read, "file")} checked, ${flagged.length || "none"} flagged.`, files: flagged.map((name) => ({ name, reason: "Flagged." })),
    });
  }

  const extraction = rec(rec(bundle.store_listing).extraction);
  if (text(extraction.status)) {
    const ok = extraction.status === "ok";
    rows.push({ id: "listing", name: "Store listing", what: "Reads what the developer says in the Chrome Web Store.", status: ok ? "Read" : "Not read", detail: "", files: [] });
  }
  if (Object.keys(getManifest(raw)).length) {
    rows.push({ id: "manifest", name: "Manifest", what: "Reads the permissions and settings the extension declares.", status: "Read", detail: "", files: [] });
  }
  if (rec(pack.network).enabled !== true) {
    rows.push({ id: "runtime", name: "Runtime and network analysis", what: "Running the extension and watching its traffic. This is a static scan, which only reads the files.", status: "Not done yet", detail: "", files: [] });
  }
  return rows;
}

/** What the code scan matched at a file and line. */
export function matchesAt(raw: unknown): (p: Place) => string[] {
  const at = new Map<string, string[]>();
  for (const m of codeMatches(rec(raw))) at.set(where(m.place), [...(at.get(where(m.place)) ?? []), m.title]);
  return (p) => (p.line === null ? [] : at.get(where(p)) ?? []);
}

/**
 * `current` is false for a report from an older scanner. Its rules and code
 * matches are left out, because their wording has changed since.
 */
export function buildEvidenceDetails(raw: unknown, findings: FindingView[], coverageNote: string | null, current: boolean): EvidenceDetails {
  const r = rec(raw);
  const permissions = buildPermissionsRows(r);
  return {
    permissions,
    manifest: buildManifestRows(r),
    code: current ? buildCodeRows(codeMatches(r)) : [],
    network: buildNetworkRows(r, permissions, findings),
    ...(current ? buildRules(r) : { rules: [], unmatchedRules: [] }),
    coverage: buildCoverageRows(r, coverageNote),
  };
}
