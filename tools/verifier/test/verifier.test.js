'use strict';
// The verifier's own forms, checked against values the scanner's Python code gives.

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');

const v = require('../verifier');
const { POLICY_DIR, POLICY_VERSIONS, loadCases, policyFile } = require('./cases');

const MIXED = {
  b: '\u00e9\n"\\',
  a: [1, null, true, false, -0, 0],
  '\u00e9': { z: '\u{1F600}\u007f\u2028\t\b\f\r' },
};

test('the policy form matches Python json.dumps with sorted keys and no spaces', () => {
  const text = v.compactSorted(MIXED);
  assert.equal(
    text,
    '{"a":[1,null,true,false,0,0],"b":"\\u00e9\\n\\"\\\\","\\u00e9":{"z":"\\ud83d\\ude00\\u007f\\u2028\\t\\b\\f\\r"}}',
  );
  assert.equal(v.sha256(text), '9ccbea16c26baf47a387bbac5b7e038ed2926f5f527806cf00b1c25aa29292e1');
});

test('the record form is RFC 8785, as the scanner writes it', () => {
  const text = v.canonical(MIXED);
  assert.equal(text, '{"a":[1,null,true,false,0,0],"b":"\u00e9\\n\\"\\\\","\u00e9":{"z":"\u{1F600}\u007f\u2028\\t\\b\\f\\r"}}');
  assert.equal(v.sha256(text), 'd0a1f48f6c1461090986b0452b1eaa2ea0b45cbb1364862aef2f2d90dc8d6240');
});

test('the two forms order keys differently above the basic plane', () => {
  const keys = { '\ue000': 1, '\u{1F600}': 2 };
  assert.equal(v.canonical(keys), '{"\u{1F600}":2,"\ue000":1}');
  assert.equal(v.compactSorted(keys), '{"\\ue000":1,"\\ud83d\\ude00":2}');
});

test('an observation id is the first 16 hex characters of the policy form of its parts', () => {
  const parts = ['rule_match', 'semgrep.bundled', null, 'example.rule', 'src/a.js:3'];
  assert.equal(v.sha256(v.compactSorted(parts)).slice(0, 16), '76954e8632ea841d');
  assert.equal(v.sha256(v.compactSorted([['b', 'a']])).slice(0, 16), '6eee5608d52c5404');
});

test('a value with no canonical form is refused, not hashed', () => {
  for (const bad of [1.5, 2 ** 53, '\ud800', { a: undefined }, () => 1]) {
    assert.throws(() => v.canonical(bad), v.Refused);
  }
  assert.throws(() => v.compactSorted(0.1), v.Refused);
});

test('the three policy files are valid and hash as their records pin them', () => {
  for (const version of POLICY_VERSIONS) {
    const policy = policyFile(version);
    assert.deepEqual(v.policyProblems(policy), [], `policy ${version}`);
    assert.equal(policy.version, version);
  }
  const pinned = new Map();
  for (const c of loadCases()) {
    if (c.kind !== 'grades') continue;
    pinned.set(c.policy.version.split('+')[0], c.policy);
  }
  for (const version of POLICY_VERSIONS) {
    const policy = policyFile(version);
    const bytes = fs.readFileSync(path.join(POLICY_DIR, `policy-${version}.json`));
    assert.equal(crypto.createHash('sha256').update(bytes).digest('hex'), pinned.get(version).file_sha256);
    assert.equal(v.policyVersion(policy), pinned.get(version).version);
  }
});

test('a policy file changed by one byte is refused', () => {
  const record = loadCases().find((c) => c.conformance_case === 'row-r4-concern').evidence_record;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'verifier-policy-'));
  try {
    const text = fs.readFileSync(path.join(POLICY_DIR, 'policy-2.json'), 'utf8');
    fs.writeFileSync(path.join(dir, 'policy-2.json'), text.replace('"concern"', '"concern" '));
    const result = v.verify(record, { policyDir: dir });
    assert.equal(result.result, 'refused');
    assert.equal(result.refusal.code, 'policy_file');
    fs.rmSync(path.join(dir, 'policy-2.json'));
    assert.equal(v.verify(record, { policyDir: dir }).refusal.code, 'policy_file');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('a policy whose rows differ from the rows applied here is invalid', () => {
  const policy = policyFile('2');
  policy.rows.R3 = 'any dimension at violation -> NEEDS_REVIEW';
  assert.match(v.policyProblems(policy).join(';'), /row R3/);
  const fewer = policyFile('2');
  delete fewer.rows.R6;
  assert.match(v.policyProblems(fewer).join(';'), /other verdict rows/);
});

test('an assertion may not reach above concern, and grading rows may not fall', () => {
  const capped = policyFile('2');
  capped.asserted_max = 'violation';
  assert.match(v.policyProblems(capped).join(';'), /above concern/);
  const falling = policyFile('2');
  falling.grading.high.static_flow = 'note';
  assert.match(v.policyProblems(falling).join(';'), /falls left to right/);
});

test('text that is not JSON, and JSON that is not an object, are refused', () => {
  for (const text of ['', '{', 'not json', '{"a":1']) {
    const r = v.verifyText(text);
    assert.equal(r.result, 'refused');
    assert.equal(r.refusal.code, 'malformed');
  }
  for (const doc of [[], null, 3, 'text', true]) {
    const r = v.verify(doc);
    assert.equal(r.result, 'refused');
    assert.equal(r.refusal.code, 'malformed');
  }
});

test('the output is the same on every run', () => {
  const record = loadCases().find((c) => c.conformance_case === 'altered-reasons-order').evidence_record;
  const once = JSON.stringify(v.verify(record));
  for (let i = 0; i < 5; i += 1) assert.equal(JSON.stringify(v.verify(structuredClone(record))), once);
});

test('the verifier does not change the record it reads', () => {
  for (const c of loadCases()) {
    if (c.kind) continue;
    const before = JSON.stringify(c.evidence_record);
    v.verify(c.evidence_record);
    assert.equal(JSON.stringify(c.evidence_record), before, c.conformance_case);
  }
});
