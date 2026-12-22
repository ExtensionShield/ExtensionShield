'use strict';
/**
 * Independent verifier for ExtensionShield evidence records, version 1.
 *
 * It reads one evidence record and the policy document the record pins, checks
 * that the record is whole, derives the decision again from the record's inputs
 * and the policy alone, and lists every place where what it derives differs
 * from what the record states.
 *
 * It shares no code with the scanner. What it relies on is written down:
 * docs/scoring/evidence-record-v1.md (the record), docs/scoring/verifier.md
 * (the derivation, and the constants below), ADR 0005 §4 and ADR 0006.
 * It uses Node's own modules only, and no network, database, model or key.
 */

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const VERIFIER = 'extensionshield-verifier';
const VERIFIER_VERSION = '1';
const RECORD_KIND = 'extensionshield.evidence_record';
const NOT_RECORDED = 'not recorded';
const SUPPORTED_POLICIES = Object.freeze(['0', '1', '2', '3']);
const DEFAULT_POLICY_DIR = path.join(__dirname, '..', '..', 'src', 'extension_shield', 'scoring', 'policy');

// ADR 0006 §3 and §4, and the record's own vocabulary (docs/scoring/verifier.md).
const DIMENSIONS = Object.freeze(['security', 'privacy', 'governance']);
const LEVELS = Object.freeze(['none', 'note', 'concern', 'violation']);
const BASES = Object.freeze(['declared', 'static_indicator', 'static_flow', 'runtime_observed']);
const METHOD_BASIS = Object.freeze({
  declaration: 'declared',
  pattern: 'static_indicator',
  dataflow: 'static_flow',
  runtime: 'runtime_observed',
  lookup: 'asserted',
});
// What a policy source's items are: the kind of observation, and its source.
const ITEM_KIND = Object.freeze({
  rule_id: ['rule_match', 'semgrep.bundled'],
  flow_rule_id: ['flow_match', 'semgrep.flow'],
  code_text: ['code_match', 'semgrep.bundled'],
  manifest: ['manifest_fact', 'manifest'],
  listing: ['listing_fact', 'store_listing'],
});
// A code match no gate condition used becomes this claim, by severity (ADR 0006 §7.4).
const ERROR_SEVERITIES = Object.freeze(['CRITICAL', 'HIGH', 'ERROR']);
const ORG_BLOCK_REASON = 'Organization policy blocks this extension';
const ORG_ALLOW_REASON = 'Organization policy explicitly allows this extension (exception)';
const ALLOW_REASON = 'No finding above a note in the checks performed';
const ALLOW_SCOPE_NOTE =
  'Limited to the checks performed: static analysis of every code file, plus the manifest, ' +
  'permissions and available store listing data. Network behavior and threat-intelligence ' +
  'reputation were not assessed.';

// The verdict rows of ADR 0006 §7, first match decides. Data, so a test can change one.
const ROWS = Object.freeze([
  Object.freeze({ row: 'R1', when: 'org_block', verdict: 'BLOCK', authority: 'org_block' }),
  Object.freeze({ row: 'R2', when: 'org_allow', verdict: 'ALLOW', authority: 'org_allow_exception' }),
  Object.freeze({ row: 'R3', when: 'level:violation', verdict: 'BLOCK', authority: 'table_violation' }),
  Object.freeze({ row: 'R4', when: 'level:concern', verdict: 'NEEDS_REVIEW', authority: 'table_concern' }),
  Object.freeze({ row: 'R5', when: 'coverage', verdict: 'NEEDS_REVIEW', authority: 'table_coverage' }),
  Object.freeze({ row: 'R6', when: 'always', verdict: 'ALLOW', authority: 'table_pass' }),
]);

const TOP_LEVEL = Object.freeze([
  'scan', 'subject', 'runs', 'inputs', 'observations', 'findings', 'decision', 'pins', 'checks', 'hashes',
]);
const HASH_FIELDS = Object.freeze(['algorithm', 'canonical_form', 'content', 'record']);
// From record version 1.1, scan.coordinator names the path that wrote the record.
const COORDINATORS = Object.freeze(['langgraph', 'typed']);

class Refused extends Error {
  constructor(code, detail) {
    super(`${code}: ${detail}`);
    this.code = code;
    this.detail = detail;
  }
}

// --- canonical forms -------------------------------------------------------------

function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function wellFormed(text) {
  // No lone surrogate: such a string has no UTF-8 form.
  return !/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/.test(text);
}

/** The RFC 8785 form the record's hashes are defined over. Whole numbers only. */
function canonical(value) {
  if (value === null) return 'null';
  if (value === true) return 'true';
  if (value === false) return 'false';
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) {
      throw new Refused('no_canonical_form', 'a number that is not a whole number every JSON reader keeps exact');
    }
    return String(value === 0 ? 0 : value);
  }
  if (typeof value === 'string') {
    if (!wellFormed(value)) throw new Refused('no_canonical_form', 'a string with a lone surrogate');
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (isObject(value)) {
    // Members ordered by the UTF-16 code units of their names, which is how
    // JavaScript compares strings.
    const keys = Object.keys(value).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${keys.map((k) => `${canonical(k)}:${canonical(value[k])}`).join(',')}}`;
  }
  throw new Refused('no_canonical_form', `a ${typeof value} has no JSON form`);
}

function hex4(unit) {
  return `\\u${unit.toString(16).padStart(4, '0')}`;
}

const SHORT_ESCAPES = { '"': '\\"', '\\': '\\\\', '\n': '\\n', '\r': '\\r', '\t': '\\t', '\b': '\\b', '\f': '\\f' };

/** A string as Python's json.dumps writes it by default: printable ASCII kept, the rest escaped. */
function asciiString(text) {
  let out = '"';
  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    const unit = text.charCodeAt(i);
    if (SHORT_ESCAPES[ch]) out += SHORT_ESCAPES[ch];
    else if (unit >= 0x20 && unit <= 0x7e) out += ch;
    else out += hex4(unit); // UTF-16 units, so a character above U+FFFF is a surrogate pair
  }
  return `${out}"`;
}

function codePointOrder(a, b) {
  const x = Array.from(a);
  const y = Array.from(b);
  for (let i = 0; i < Math.min(x.length, y.length); i += 1) {
    const d = x[i].codePointAt(0) - y[i].codePointAt(0);
    if (d !== 0) return d;
  }
  return x.length - y.length;
}

/**
 * The sorted, compact JSON form the scanner hashes the policy document and its
 * short ids with (Python's json.dumps with sort_keys and no spaces). It is not
 * RFC 8785: text outside printable ASCII is escaped.
 */
function compactSorted(value) {
  if (value === null) return 'null';
  if (value === true) return 'true';
  if (value === false) return 'false';
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) {
      throw new Refused('no_canonical_form', 'the policy or an id holds a number that is not whole');
    }
    return String(value === 0 ? 0 : value);
  }
  if (typeof value === 'string') return asciiString(value);
  if (Array.isArray(value)) return `[${value.map(compactSorted).join(',')}]`;
  if (isObject(value)) {
    const keys = Object.keys(value).sort(codePointOrder);
    return `{${keys.map((k) => `${asciiString(k)}:${compactSorted(value[k])}`).join(',')}}`;
  }
  throw new Refused('no_canonical_form', `a ${typeof value} has no JSON form`);
}

function sha256(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

function shortHash(parts) {
  return sha256(compactSorted(parts)).slice(0, 16);
}

// --- the record --------------------------------------------------------------------

function contentView(record) {
  const view = {};
  for (const [key, value] of Object.entries(record)) {
    if (key === 'scan' || key === 'hashes') continue;
    view[key] = value;
  }
  if (Array.isArray(view.runs)) {
    view.runs = view.runs.map((run) => {
      if (!isObject(run)) return run;
      const kept = {};
      for (const [k, v] of Object.entries(run)) if (k !== 'duration_ms' && k !== 'late') kept[k] = v;
      return kept;
    });
  }
  return view;
}

function recordHashes(record) {
  const content = sha256(canonical(contentView(record)));
  const body = {};
  for (const [key, value] of Object.entries(record)) if (key !== 'hashes') body[key] = value;
  body.hashes = { content };
  return { algorithm: 'sha256', canonical_form: 'RFC 8785', content, record: sha256(canonical(body)) };
}

/** Throws Refused when the document is not a whole version-1 evidence record. */
function checkRecord(record) {
  if (!isObject(record)) throw new Refused('malformed', 'the document is not a JSON object');
  if (record.record_kind !== RECORD_KIND) throw new Refused('not_a_record', 'record_kind is not an evidence record');
  const version = record.record_version;
  if (typeof version !== 'string' || version === '') throw new Refused('unknown_version', 'no record_version');
  const major = version.split('.', 1)[0];
  if (major === '0') {
    throw new Refused('version_0', 'a version-0 record holds no gate conditions, so the decision cannot be derived');
  }
  if (major !== '1') throw new Refused('unknown_version', `record version ${JSON.stringify(version)} is not version 1`);
  const missing = TOP_LEVEL.filter((key) => !(key in record));
  if (missing.length) throw new Refused('incomplete', `missing ${missing.join(', ')}`);
  const expected = recordHashes(record);
  const stated = isObject(record.hashes) ? record.hashes : {};
  if (stated.content !== expected.content) throw new Refused('content_hash', 'the content hash does not match the record');
  if (stated.record !== expected.record) throw new Refused('record_hash', 'the record hash does not match the record');
  const names = Object.keys(stated).sort();
  if (
    names.join(',') !== [...HASH_FIELDS].sort().join(',') ||
    stated.algorithm !== 'sha256' ||
    stated.canonical_form !== 'RFC 8785'
  ) {
    throw new Refused('hashes_form', 'hashes must hold algorithm, canonical_form, content and record, as version 1 states them');
  }
  const subject = isObject(record.subject) ? record.subject.id : undefined;
  const decidedAbout = isObject(record.inputs) ? record.inputs.subject_id : undefined;
  if (
    subject !== undefined && subject !== null && subject !== NOT_RECORDED &&
    decidedAbout !== undefined && decidedAbout !== null && subject !== decidedAbout
  ) {
    throw new Refused('subject_mismatch', 'the decision is about other bytes than the subject');
  }
  if (minorVersion(version) >= 1) {
    const coordinator = isObject(record.scan) ? record.scan.coordinator : undefined;
    if (!COORDINATORS.includes(coordinator)) {
      throw new Refused('coordinator', 'from version 1.1 scan.coordinator must name the path that wrote the record: langgraph or typed');
    }
  }
  return expected;
}

/** The part of a record version after the dot, as a number; 0 when there is none. */
function minorVersion(version) {
  const parts = version.split('.');
  return parts.length > 1 && /^[0-9]+$/.test(parts[1]) ? Number(parts[1]) : 0;
}

// --- the policy --------------------------------------------------------------------

function pinnedPolicy(record) {
  const pin = isObject(record.pins) && isObject(record.pins.policy) ? record.pins.policy : null;
  if (!pin || typeof pin.version !== 'string' || typeof pin.sha256 !== 'string') {
    throw new Refused('incomplete', 'the record pins no policy');
  }
  const version = pin.version.split('+', 1)[0];
  if (!SUPPORTED_POLICIES.includes(version)) {
    throw new Refused('unsupported_policy', `policy version ${JSON.stringify(version)} is not one of ${SUPPORTED_POLICIES.join(', ')}`);
  }
  return { version, pin };
}

/** The verdict a policy's text gives a row: the word after the arrow. */
function rowVerdict(text) {
  const after = String(text).split('->')[1];
  return after === undefined ? null : after.trim().split(/[\s,(]/)[0];
}

/**
 * Problems that make a policy document unusable here: the rules of ADR 0006 §5, §6
 * and §9, and rows that are not the rows this verifier applies. Empty when none.
 */
function policyProblems(policy, rows = ROWS) {
  const out = [];
  if (!isObject(policy)) return ['the policy is not an object'];
  const grading = isObject(policy.grading) ? policy.grading : {};
  const claims = isObject(policy.claims) ? policy.claims : {};
  const sources = isObject(policy.sources) ? policy.sources : {};
  const rulepack = isObject(policy.rulepack) ? policy.rulepack : {};
  for (const [impact, row] of Object.entries(grading)) {
    const ranks = BASES.map((basis) => (isObject(row) ? LEVELS.indexOf(row[basis]) : -1));
    if (ranks.some((r) => r < 0)) out.push(`grading row ${impact} has a level that is not one of ${LEVELS.join(', ')}`);
    else if (ranks.some((r, i) => i > 0 && r < ranks[i - 1])) out.push(`grading row ${impact} falls left to right`);
  }
  if (!LEVELS.includes(policy.asserted_max)) out.push('asserted_max is not a level');
  else if (LEVELS.indexOf(policy.asserted_max) > LEVELS.indexOf('concern')) out.push('an assertion may reach above concern');
  const entries = { ...claims };
  for (const [name, entry] of Object.entries(rulepack)) entries[`rulepack.${name}:*`] = entry;
  for (const [claim, entry] of Object.entries(entries)) {
    if (!isObject(entry)) {
      out.push(`${claim}: not an object`);
      continue;
    }
    if (!DIMENSIONS.includes(entry.dimension)) out.push(`${claim}: unknown dimension`);
    if (!Object.prototype.hasOwnProperty.call(grading, entry.impact)) out.push(`${claim}: unknown impact`);
    if ('report_only' in entry && entry.report_only !== true) out.push(`${claim}: report_only is true or absent`);
    const grant = entry.grant;
    if (grant && (!isObject(grant) || !LEVELS.includes(grant.level) || !BASES.includes(grant.from) || !grant.justification)) {
      out.push(`${claim}: grant needs a level, a basis and a justification`);
    }
    const rule = entry.derive;
    if (rule) {
      const names = isObject(rule) ? [...(rule.requires || []), ...(rule.any_of || [])] : [];
      if (!names.length) out.push(`${claim}: derivation has no inputs`);
      for (const name of names) {
        if (!isObject(claims[name]) || 'derive' in claims[name]) out.push(`${claim}: input ${name} is not a registered base claim`);
      }
      if (!isObject(rule) || !rule.established_by) out.push(`${claim}: derivation names no rule`);
      const extra = isObject(rule) ? Object.keys(rule).filter((k) => !['requires', 'any_of', 'qualifiers', 'established_by'].includes(k)) : [];
      if (extra.length) out.push(`${claim}: derivation may only require presence`);
    }
  }
  for (const [key, source] of Object.entries(sources)) {
    if (!Array.isArray(source) || source.length !== 3) {
      out.push(`source ${key}: not a claim, a method and an item kind`);
      continue;
    }
    const [claim, method, itemsAre] = source;
    if (!isObject(claims[claim]) || 'derive' in claims[claim]) out.push(`source ${key}: ${claim} is not a base claim`);
    if (!(method in METHOD_BASIS)) out.push(`source ${key}: unknown method ${method}`);
    if (!(itemsAre in ITEM_KIND)) out.push(`source ${key}: unknown item kind ${itemsAre}`);
  }
  const stated = isObject(policy.rows) ? policy.rows : {};
  const names = Object.keys(stated).sort().join(',');
  if (names !== rows.map((r) => r.row).sort().join(',')) out.push('the policy names other verdict rows than R1 to R6');
  for (const row of rows) {
    if (row.row in stated && rowVerdict(stated[row.row]) !== row.verdict) {
      out.push(`row ${row.row}: the policy gives ${rowVerdict(stated[row.row])}, this verifier applies ${row.verdict}`);
    }
  }
  return out;
}

/** The policy document a record pins, read from its file and checked against both pinned hashes. */
function loadPolicy(record, policyDir = DEFAULT_POLICY_DIR) {
  const { version, pin } = pinnedPolicy(record);
  const file = path.join(policyDir, `policy-${version}.json`);
  let bytes;
  try {
    bytes = fs.readFileSync(file);
  } catch (err) {
    throw new Refused('policy_file', `no policy file for version ${version}`);
  }
  const fileHash = crypto.createHash('sha256').update(bytes).digest('hex');
  if (pin.file_sha256 !== fileHash) {
    throw new Refused('policy_file', `policy-${version}.json is not the file the record pins`);
  }
  let policy;
  try {
    policy = JSON.parse(bytes.toString('utf8'));
  } catch (err) {
    throw new Refused('policy_file', `policy-${version}.json is not JSON`);
  }
  const documentHash = sha256(compactSorted(policy));
  if (policy.version !== version || pin.sha256 !== documentHash) {
    throw new Refused('policy_hash', 'the policy document does not hash to the pinned policy');
  }
  if (pin.version !== `${version}+${documentHash.slice(0, 12)}`) {
    throw new Refused('policy_hash', 'the pinned policy version names another document');
  }
  const problems = policyProblems(policy);
  if (problems.length) throw new Refused('policy_invalid', problems.join('; '));
  return policy;
}

/** The level a grading cell gives. */
function gradeCell(policy, impact, basis) {
  const row = isObject(policy.grading) ? policy.grading[impact] : undefined;
  return isObject(row) ? row[basis] : undefined;
}

function policyVersion(policy) {
  return `${policy.version}+${sha256(compactSorted(policy)).slice(0, 12)}`;
}

// --- inputs ------------------------------------------------------------------------

function need(condition, where) {
  if (!condition) throw new Refused('inputs', `the record's inputs are not in the version-1 form: ${where}`);
}

function isText(value) {
  return typeof value === 'string';
}

function optionalText(value) {
  return value === null || value === undefined || typeof value === 'string';
}

/** The inputs of the decision, checked for the shape the derivation reads. */
function readInputs(inputs) {
  need(isObject(inputs), 'inputs');
  for (const key of ['subject_id', 'gates', 'rules', 'code_matches', 'coverage', 'org_policy']) {
    need(key in inputs, `inputs.${key} is missing`);
  }
  need(optionalText(inputs.subject_id), 'inputs.subject_id');
  need(Array.isArray(inputs.gates), 'inputs.gates');
  inputs.gates.forEach((gate, i) => {
    const at = `inputs.gates.${i}`;
    need(isObject(gate) && isText(gate.gate_id), `${at}.gate_id`);
    need(typeof gate.triggered === 'boolean', `${at}.triggered`);
    need(Array.isArray(gate.reasons) && gate.reasons.every(isText), `${at}.reasons`);
    need(isObject(gate.conditions), `${at}.conditions`);
    for (const [code, items] of Object.entries(gate.conditions)) {
      need(Array.isArray(items) && items.every(isText), `${at}.conditions.${code}`);
    }
  });
  need(Array.isArray(inputs.rules), 'inputs.rules');
  inputs.rules.forEach((rule, i) => {
    const at = `inputs.rules.${i}`;
    need(isObject(rule) && isText(rule.rule_id), `${at}.rule_id`);
    need(optionalText(rule.verdict), `${at}.verdict`);
    need(typeof rule.advisory === 'boolean', `${at}.advisory`);
    need(typeof rule.has_evidence === 'boolean', `${at}.has_evidence`);
    for (const key of ['finding', 'recommended_action', 'explanation']) need(optionalText(rule[key]), `${at}.${key}`);
  });
  need(Array.isArray(inputs.code_matches), 'inputs.code_matches');
  inputs.code_matches.forEach((match, i) => {
    const at = `inputs.code_matches.${i}`;
    need(isObject(match) && isText(match.check_id), `${at}.check_id`);
    need(optionalText(match.file_path), `${at}.file_path`);
    need(match.line_number === null || match.line_number === undefined || Number.isSafeInteger(match.line_number), `${at}.line_number`);
    need(optionalText(match.severity), `${at}.severity`);
  });
  const coverage = inputs.coverage;
  need(isObject(coverage) && Array.isArray(coverage.gaps) && coverage.gaps.every(isText), 'inputs.coverage.gaps');
  need(typeof coverage.analyzed === 'boolean', 'inputs.coverage.analyzed');
  const org = inputs.org_policy;
  need(
    org === null ||
      (isObject(org) && optionalText(org.extension_id) &&
        Array.isArray(org.allow_ids) && org.allow_ids.every(isText) &&
        Array.isArray(org.block_ids) && org.block_ids.every(isText)),
    'inputs.org_policy',
  );
  return inputs;
}

// --- derivation (ADR 0006 §3: project, derive, assess, resolve) ------------------------

function rank(order, value, what) {
  const at = order.indexOf(value);
  if (at < 0) throw new Refused('policy_reference', `${what} ${JSON.stringify(value)} is not one of ${order.join(', ')}`);
  return at;
}

function claimEntry(claim, policy) {
  let entry;
  if (claim.startsWith('rulepack.')) {
    const colon = claim.indexOf(':');
    const head = colon < 0 ? claim : claim.slice(0, colon);
    const dot = head.indexOf('.');
    entry = isObject(policy.rulepack) ? policy.rulepack[head.slice(dot + 1)] : undefined;
  } else {
    entry = isObject(policy.claims) && Object.prototype.hasOwnProperty.call(policy.claims, claim)
      ? policy.claims[claim]
      : undefined;
  }
  if (!isObject(entry)) throw new Refused('policy_reference', `the policy has no claim ${JSON.stringify(claim)}`);
  return entry;
}

/** The level a claim reaches at a basis, and whether a grant set it. */
function grade(claim, basis, policy) {
  const entry = claimEntry(claim, policy);
  if (basis === 'asserted') return { level: policy.asserted_max, grant: false };
  const level = gradeCell(policy, entry.impact, basis);
  if (typeof level !== 'string') {
    throw new Refused('policy_reference', `the policy has no grading cell ${entry.impact}/${basis}`);
  }
  const grant = entry.grant;
  if (
    isObject(grant) &&
    rank(BASES, basis, 'basis') >= rank(BASES, grant.from, 'basis') &&
    rank(LEVELS, grant.level, 'level') > rank(LEVELS, level, 'level')
  ) {
    return { level: grant.level, grant: true };
  }
  return { level, grant: false };
}

function reportOnly(claim, policy) {
  return Boolean(claimEntry(claim, policy).report_only);
}

/** The level a finding counts with: its grade, or none for a report-only claim. */
function decidedLevel(claim, basis, policy) {
  return reportOnly(claim, policy) ? 'none' : grade(claim, basis, policy).level;
}

function locatorOf(match) {
  const file = match.file_path;
  if (!file) return null;
  const line = match.line_number;
  return line ? `${file}:${line}` : file;
}

function byText(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function uniqueInOrder(items) {
  return [...new Set(items)];
}

function basisOf(observations) {
  const bases = observations.map((o) => METHOD_BASIS[o.method]);
  const chain = bases.filter((b) => BASES.includes(b));
  if (chain.length) return chain.reduce((best, b) => (BASES.indexOf(b) > BASES.indexOf(best) ? b : best));
  return bases[0];
}

/** Observations and base findings from the gate conditions, the rules and the code matches. */
function project(inputs, policy) {
  const subjectId = inputs.subject_id === undefined ? null : inputs.subject_id;
  const locations = new Map();
  for (const match of inputs.code_matches) {
    if (!locations.has(match.check_id)) locations.set(match.check_id, []);
    locations.get(match.check_id).push(locatorOf(match));
  }
  const observations = new Map();
  const support = new Map();
  const fired = new Set();
  const consumed = new Set();

  function observe(claim, method, itemsAre, item) {
    const kind = ITEM_KIND[itemsAre];
    if (!kind) throw new Refused('policy_reference', `a policy source has items of unknown kind ${JSON.stringify(itemsAre)}`);
    if (!(method in METHOD_BASIS)) throw new Refused('policy_reference', `a policy source has unknown method ${JSON.stringify(method)}`);
    const locators = itemsAre === 'rule_id' ? (locations.get(item) || [null]) : [null];
    for (const locator of locators) {
      const id = shortHash([kind[0], kind[1], subjectId, item, locator]);
      observations.set(id, { id, kind: kind[0], method, source: kind[1], item, locator });
      if (!support.has(claim)) support.set(claim, new Set());
      support.get(claim).add(id);
    }
  }

  const sources = isObject(policy.sources) ? policy.sources : {};
  for (const gate of inputs.gates) {
    for (const [code, items] of Object.entries(gate.conditions)) {
      const key = `${gate.gate_id}.${code}`;
      fired.add(key);
      if (!Object.prototype.hasOwnProperty.call(sources, key)) continue;
      const [claim, method, itemsAre] = sources[key];
      for (const item of items) {
        if (itemsAre === 'rule_id') consumed.add(item);
        observe(claim, method, itemsAre, item);
      }
    }
  }
  for (const rule of inputs.rules) {
    if (rule.verdict !== 'BLOCK' && rule.verdict !== 'NEEDS_REVIEW') continue;
    const ruleClass = rule.advisory ? 'advisory' : rule.verdict === 'BLOCK' ? 'block' : 'review';
    const method = rule.has_evidence ? 'pattern' : 'declaration';
    observe(`rulepack.${ruleClass}:${rule.rule_id}`, method, method === 'pattern' ? 'code_text' : 'manifest', rule.rule_id);
  }
  for (const match of inputs.code_matches) {
    if (consumed.has(match.check_id)) continue;
    const severity = (match.severity || '').toUpperCase();
    const tier = ERROR_SEVERITIES.includes(severity) ? 'error' : 'warning';
    observe(`unclassified_code_finding.${tier}`, 'pattern', 'rule_id', match.check_id);
  }

  const findings = [];
  for (const claim of [...support.keys()].sort(codePointOrder)) {
    const entry = claimEntry(claim, policy);
    const ids = [...support.get(claim)].sort(codePointOrder);
    findings.push({
      id: `${claim}#${shortHash([ids]).slice(0, 8)}`,
      claim,
      dimension: entry.dimension,
      impact: entry.impact,
      basis: basisOf(ids.map((id) => observations.get(id))),
      observations: ids,
      qualifiers: [],
      derived_from: [],
      derivation_rule: null,
    });
  }
  return { observations, findings, fired };
}

/** Derived findings: a registered rule that fired, with the claims it requires present. Adds, never removes. */
function derive(findings, fired, policy) {
  const byClaim = new Map(findings.map((f) => [f.claim, f]));
  const out = [...findings];
  const claims = isObject(policy.claims) ? policy.claims : {};
  for (const claim of Object.keys(claims).sort(codePointOrder)) {
    const rule = claims[claim].derive;
    if (!isObject(rule) || !fired.has(rule.established_by)) continue;
    const requires = rule.requires || [];
    const anyOf = rule.any_of || [];
    if (requires.some((name) => !byClaim.has(name))) continue;
    const optional = anyOf.filter((name) => byClaim.has(name)).map((name) => byClaim.get(name));
    if (anyOf.length && !optional.length) continue;
    const inputs = [...requires.map((name) => byClaim.get(name)), ...optional];
    const behavioral = inputs.map((f) => f.basis).filter((b) => BASES.includes(b) && b !== 'declared');
    const basis = behavioral.length
      ? behavioral.reduce((weakest, b) => (BASES.indexOf(b) < BASES.indexOf(weakest) ? b : weakest))
      : 'declared';
    const ids = [...new Set(inputs.flatMap((f) => f.observations))].sort(codePointOrder);
    const entry = claims[claim];
    out.push({
      id: `${claim}#${shortHash([ids]).slice(0, 8)}`,
      claim,
      dimension: entry.dimension,
      impact: entry.impact,
      basis,
      observations: ids,
      qualifiers: [...(rule.qualifiers || [])],
      derived_from: inputs.map((f) => f.id).sort(codePointOrder),
      derivation_rule: rule.established_by,
    });
  }
  return out;
}

/** One assessment per dimension. Coverage never changes a level. */
function assess(findings, coverage, policy) {
  const gaps = uniqueInOrder(coverage.gaps.filter((g) => g));
  const state = gaps.length === 0 ? 'complete' : coverage.analyzed ? 'partial' : 'none';
  return DIMENSIONS.map((dimension) => {
    const graded = findings
      .filter((f) => f.dimension === dimension)
      .map((f) => [decidedLevel(f.claim, f.basis, policy), f]);
    let level = 'none';
    for (const [lv] of graded) if (rank(LEVELS, lv, 'level') > LEVELS.indexOf(level)) level = lv;
    const deciding = level === 'none' ? [] : graded.filter(([lv]) => lv === level).map(([, f]) => f.id).sort(codePointOrder);
    return { dimension, level, coverage: state, deciding, missing: gaps };
  });
}

function rowApplies(row, assessments, org) {
  const id = org && org.extension_id ? org.extension_id : '';
  if (row.when === 'org_block') return Boolean(org) && Boolean(id) && org.block_ids.includes(id);
  if (row.when === 'org_allow') return Boolean(org) && Boolean(id) && org.allow_ids.includes(id);
  if (row.when.startsWith('level:')) return assessments.some((a) => a.level === row.when.slice(6));
  if (row.when === 'coverage') return assessments.some((a) => a.coverage !== 'complete');
  if (row.when === 'always') return true;
  throw new Error(`unknown row condition ${row.when}`);
}

/** The table's own reasons for a row, before they are worded from their sources. */
function rowReasons(row, assessments) {
  if (row.when === 'org_block') return [ORG_BLOCK_REASON];
  if (row.when === 'org_allow') return [ORG_ALLOW_REASON];
  if (row.when.startsWith('level:')) {
    const level = row.when.slice(6);
    return assessments
      .filter((a) => a.level === level)
      .map((a) => `${a.dimension}: ${level} (${a.deciding.slice(0, 3).join(', ')})`);
  }
  if (row.when === 'coverage') {
    const short = assessments.filter((a) => a.coverage !== 'complete');
    const missing = uniqueInOrder(short.flatMap((a) => a.missing));
    return [`Required coverage is ${short[0].coverage}`, ...missing.slice(0, 3)];
  }
  return [ALLOW_REASON, ALLOW_SCOPE_NOTE];
}

/** A block's or a review's reasons, worded by what produced each deciding finding. */
function plainReasons(row, assessments, findings, inputs, policy, tableReasons) {
  if (row.when === 'coverage') {
    const gaps = uniqueInOrder(assessments.filter((a) => a.coverage !== 'complete').flatMap((a) => a.missing));
    return gaps.length ? gaps : tableReasons;
  }
  if (!row.when.startsWith('level:')) return tableReasons;
  const level = row.when.slice(6);
  const deciding = new Set(assessments.filter((a) => a.level === level).flatMap((a) => a.deciding));
  const gatesOf = new Map();
  const add = (claim, gateId) => {
    if (!gatesOf.has(claim)) gatesOf.set(claim, []);
    gatesOf.get(claim).push(gateId);
  };
  for (const [key, source] of Object.entries(policy.sources || {})) add(source[0], key.split('.')[0]);
  for (const [claim, entry] of Object.entries(policy.claims || {})) {
    if (isObject(entry.derive)) add(claim, String(entry.derive.established_by).split('.')[0]);
  }
  const gates = new Map(inputs.gates.filter((g) => g.triggered).map((g) => [g.gate_id, g]));
  const rules = new Map(inputs.rules.map((r) => [r.rule_id, r]));
  const fromGates = [];
  const fromRules = [];
  let codeMatches = 0;
  for (const finding of [...findings].sort((a, b) => codePointOrder(a.id, b.id))) {
    if (!deciding.has(finding.id)) continue;
    if (finding.claim.startsWith('rulepack.')) {
      const rule = rules.get(finding.claim.slice(finding.claim.indexOf(':') + 1));
      const text = rule && (rule.finding || rule.recommended_action || rule.explanation);
      if (text) fromRules.push(text);
    } else if (finding.claim.startsWith('unclassified_code_finding.')) {
      codeMatches += finding.observations.length;
    } else {
      for (const gateId of gatesOf.get(finding.claim) || []) {
        const gate = gates.get(gateId);
        if (gate) fromGates.push(...gate.reasons.slice(0, 2));
      }
    }
  }
  const reasons = [...fromGates, ...fromRules];
  if (codeMatches) {
    reasons.push(
      `Static analysis matched ${codeMatches} code pattern${codeMatches !== 1 ? 's' : ''} ` +
        `that need${codeMatches === 1 ? 's' : ''} review`,
    );
  }
  const unique = uniqueInOrder(reasons);
  return unique.length ? unique : tableReasons;
}

/**
 * The decision, derived from a record's inputs and a policy document alone.
 * `rows` is for tests that change a verdict row.
 */
function decide(inputs, policy, rows = ROWS) {
  readInputs(inputs);
  const projected = project(inputs, policy);
  const findings = derive(projected.findings, projected.fired, policy);
  const assessments = assess(findings, inputs.coverage, policy);
  const org = inputs.org_policy;
  const row = rows.find((r) => rowApplies(r, assessments, org));
  if (!row) throw new Refused('policy_reference', 'no verdict row applies');
  const tableReasons = rowReasons(row, assessments);
  const decision = {
    verdict: row.verdict,
    authority: row.authority,
    deciding_row: row.row,
    policy_version: policyVersion(policy),
    insufficient_data: row.when === 'coverage',
    reasons: plainReasons(row, assessments, findings, inputs, policy, tableReasons),
    assessments,
  };
  const findingRows = findings
    .map((f) => {
      const graded = grade(f.claim, f.basis, policy);
      return {
        id: f.id,
        claim: f.claim,
        dimension: f.dimension,
        impact: f.impact,
        basis: f.basis,
        level: decidedLevel(f.claim, f.basis, policy),
        grant: graded.grant,
        observations: f.observations,
        qualifiers: f.qualifiers,
        derived_from: f.derived_from,
        derivation_rule: f.derivation_rule,
      };
    })
    .sort((a, b) => codePointOrder(a.id, b.id));
  const observationRows = [...projected.observations.values()].sort((a, b) => codePointOrder(a.id, b.id));
  return { observations: observationRows, findings: findingRows, decision };
}

// --- comparing ---------------------------------------------------------------------

const COMPARED_DECISION = Object.freeze([
  'verdict', 'authority', 'deciding_row', 'policy_version', 'insufficient_data', 'reasons', 'assessments',
]);

function sameJson(a, b) {
  return canonicalOrNull(a) === canonicalOrNull(b);
}

function canonicalOrNull(value) {
  try {
    return canonical(value === undefined ? null : value);
  } catch (err) {
    return `\u0000unrepresentable:${String(value)}`;
  }
}

function stated(value) {
  return value === undefined ? null : value;
}

/** An ordered list: compared place by place. */
function orderedDifferences(where, recorded, derived, out, keyOf = null) {
  if (!Array.isArray(recorded)) {
    out.push({ path: where, recorded: stated(recorded), derived });
    return;
  }
  if (recorded.length !== derived.length) {
    out.push({ path: `${where}.length`, recorded: recorded.length, derived: derived.length });
  }
  for (let i = 0; i < Math.min(recorded.length, derived.length); i += 1) {
    if (!sameJson(recorded[i], derived[i])) {
      const key = keyOf ? keyOf(derived[i]) : String(i);
      out.push({ path: `${where}[${key}]`, recorded: recorded[i], derived: derived[i] });
    }
  }
}

/** A list of entries with ids: compared by id, then for order. */
function keyedDifferences(where, recorded, derived, out) {
  if (!Array.isArray(recorded)) {
    out.push({ path: where, recorded: stated(recorded), derived });
    return;
  }
  const want = new Map(derived.map((entry) => [entry.id, entry]));
  const have = new Map();
  recorded.forEach((entry, i) => {
    const id = isObject(entry) && typeof entry.id === 'string' ? entry.id : `#${i}`;
    if (!have.has(id)) have.set(id, []);
    have.get(id).push(entry);
  });
  const ids = [...new Set([...want.keys(), ...have.keys()])].sort(codePointOrder);
  for (const id of ids) {
    const mine = want.has(id) ? want.get(id) : null;
    const theirs = have.get(id) || [];
    if (theirs.length > 1) out.push({ path: `${where}[${id}]`, recorded: theirs, derived: mine });
    else if (!theirs.length || !sameJson(theirs[0], mine)) {
      out.push({ path: `${where}[${id}]`, recorded: theirs.length ? theirs[0] : null, derived: mine });
    }
  }
  const order = recorded.map((entry) => (isObject(entry) ? entry.id : null));
  const sorted = [...order].sort((a, b) => codePointOrder(String(a), String(b)));
  if (!out.some((d) => d.path.startsWith(`${where}[`)) && !sameJson(order, sorted)) {
    out.push({ path: `${where}.order`, recorded: order, derived: sorted });
  }
}

/**
 * Every place where the derived decision differs from what the record states.
 * Paths: decision.<field>, decision.reasons[i], decision.assessments[<dimension>],
 * findings[<id>], observations[<id>], and .length or .order where those differ.
 */
function differences(record, derived) {
  const out = [];
  const decision = isObject(record.decision) ? record.decision : {};
  for (const key of COMPARED_DECISION) {
    if (key === 'reasons') orderedDifferences('decision.reasons', decision.reasons, derived.decision.reasons, out);
    else if (key === 'assessments') {
      orderedDifferences('decision.assessments', decision.assessments, derived.decision.assessments, out, (a) => a.dimension);
    } else if (!sameJson(decision[key], derived.decision[key])) {
      out.push({ path: `decision.${key}`, recorded: stated(decision[key]), derived: derived.decision[key] });
    }
  }
  keyedDifferences('findings', record.findings, derived.findings, out);
  keyedDifferences('observations', record.observations, derived.observations, out);
  return out;
}

// --- one record --------------------------------------------------------------------

function summaryOf(record, decision) {
  return {
    verdict: decision.verdict,
    deciding_row: decision.deciding_row,
    reasons: decision.reasons,
    assessments: decision.assessments.map((a) => ({ dimension: a.dimension, level: a.level, coverage: a.coverage, deciding: a.deciding })),
  };
}

/**
 * Verify one parsed document. Returns a plain result; never throws for a bad record.
 * options.policyDir: where policy-<version>.json files are.
 */
function verify(document, options = {}) {
  const result = { verifier: VERIFIER, verifier_version: VERIFIER_VERSION };
  try {
    const hashes = checkRecord(document);
    result.record = {
      record_version: document.record_version,
      content_hash: hashes.content,
      record_hash: hashes.record,
      policy_version: document.pins && document.pins.policy ? document.pins.policy.version : null,
    };
    const policy = loadPolicy(document, options.policyDir || DEFAULT_POLICY_DIR);
    const derived = decide(document.inputs, policy);
    const found = differences(document, derived);
    result.result = found.length ? 'disagree' : 'agree';
    result.derived = summaryOf(document, derived.decision);
    result.differences = found;
  } catch (err) {
    if (!(err instanceof Refused)) throw err;
    result.result = 'refused';
    result.refusal = { code: err.code, detail: err.detail };
  }
  return result;
}

/** Verify a document given as JSON text. */
function verifyText(text, options = {}) {
  let document;
  try {
    document = JSON.parse(text);
  } catch (err) {
    return {
      verifier: VERIFIER,
      verifier_version: VERIFIER_VERSION,
      result: 'refused',
      refusal: { code: 'malformed', detail: 'the document is not JSON' },
    };
  }
  return verify(document, options);
}

module.exports = {
  ALLOW_SCOPE_NOTE,
  BASES,
  COORDINATORS,
  DEFAULT_POLICY_DIR,
  DIMENSIONS,
  LEVELS,
  METHOD_BASIS,
  NOT_RECORDED,
  RECORD_KIND,
  ROWS,
  Refused,
  SUPPORTED_POLICIES,
  VERIFIER_VERSION,
  canonical,
  checkRecord,
  compactSorted,
  decide,
  decidedLevel,
  differences,
  grade,
  gradeCell,
  loadPolicy,
  policyProblems,
  policyVersion,
  recordHashes,
  sha256,
  verify,
  verifyText,
};
