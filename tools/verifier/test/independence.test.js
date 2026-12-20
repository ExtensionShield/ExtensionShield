'use strict';
// The verifier shares no code with the scanner: it loads only Node's own modules,
// and it runs and passes from a copy that holds nothing but its own folder, the
// conformance cases and the policy files.

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { test } = require('node:test');

const { CASES_DIR, POLICY_DIR, ROOT, loadCases } = require('./cases');

const HERE = path.resolve(__dirname, '..');
const CLI = path.join(HERE, 'cli.js');
const IN_COPY = process.env.VERIFIER_IN_COPY === '1';

function sources(folder) {
  return fs.readdirSync(folder, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(folder, entry.name);
    if (entry.isDirectory()) return sources(full);
    return entry.name.endsWith('.js') ? [full] : [];
  });
}

test('every module the verifier loads is a Node built-in or its own file', () => {
  for (const file of sources(HERE)) {
    const text = fs.readFileSync(file, 'utf8');
    assert.doesNotMatch(text, /\bimport\s|\bimport\(/, file);
    for (const [, name] of text.matchAll(/require\(\s*['"]([^'"]+)['"]\s*\)/g)) {
      const own = name.startsWith('./') || name.startsWith('../');
      if (own) {
        const target = path.resolve(path.dirname(file), name);
        assert.ok(target.startsWith(HERE + path.sep), `${file} loads ${name} from outside tools/verifier`);
      } else {
        assert.ok(name.startsWith('node:'), `${file} loads ${name}`);
      }
    }
  }
});

function copyTree(from, to, keep = () => true) {
  fs.mkdirSync(to, { recursive: true });
  for (const entry of fs.readdirSync(from, { withFileTypes: true })) {
    const a = path.join(from, entry.name);
    const b = path.join(to, entry.name);
    if (entry.isDirectory()) copyTree(a, b, keep);
    else if (keep(entry.name)) fs.copyFileSync(a, b);
  }
}

test('the verifier runs and passes from a copy holding only its folder, the cases and the policy files', { skip: IN_COPY }, () => {
  const copy = fs.mkdtempSync(path.join(os.tmpdir(), 'verifier-copy-'));
  try {
    copyTree(HERE, path.join(copy, 'tools', 'verifier'));
    copyTree(CASES_DIR, path.join(copy, 'tests', 'conformance', 'cases'));
    copyTree(POLICY_DIR, path.join(copy, 'src', 'extension_shield', 'scoring', 'policy'), (n) => /^policy-\d+\.json$/.test(n));
    const tests = fs
      .readdirSync(path.join(copy, 'tools', 'verifier', 'test'))
      .filter((n) => n.endsWith('.test.js'))
      .map((n) => path.join('tools', 'verifier', 'test', n));
    // A test runner tells its children so through NODE_TEST_CONTEXT; a run
    // started with it reports to no one, so it is left out.
    const env = { ...process.env, VERIFIER_IN_COPY: '1' };
    delete env.NODE_TEST_CONTEXT;
    const run = spawnSync(process.execPath, ['--test', '--test-reporter=tap', ...tests], {
      cwd: copy,
      env,
      encoding: 'utf8',
    });
    assert.equal(run.status, 0, run.stdout.slice(-3000) + run.stderr.slice(-2000));
    const count = (name) => Number((run.stdout.match(new RegExp(`^# ${name} (\\d+)$`, 'm')) || [])[1]);
    assert.ok(count('pass') >= 50, run.stdout.slice(-1500));
    assert.equal(count('fail'), 0);
    assert.equal(count('skipped'), 1); // this test, in the copy
    assert.doesNotMatch(path.resolve(copy), new RegExp(`^${ROOT.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`));
  } finally {
    fs.rmSync(copy, { recursive: true, force: true });
  }
});

function cli(args) {
  return spawnSync(process.execPath, [CLI, ...args], { encoding: 'utf8' });
}

function caseFile(name) {
  return path.join(CASES_DIR, `${name}.json`);
}

test('the command line exits 0 when every record agrees, 1 on a disagreement, 2 on a refusal, 3 on a usage error', () => {
  assert.equal(cli([caseFile('row-r4-concern')]).status, 0);
  assert.equal(cli([caseFile('altered-verdict')]).status, 1);
  assert.equal(cli([caseFile('refused-policy-hash')]).status, 2);
  assert.equal(cli([caseFile('altered-verdict'), caseFile('refused-policy-hash')]).status, 1);
  assert.equal(cli([]).status, 3);
  assert.equal(cli(['--no-such-option', caseFile('row-r4-concern')]).status, 3);
  assert.equal(cli([path.join(CASES_DIR, 'no-such-case.json')]).status, 3);
});

test('the command line gives one line of JSON per file, and a summary on request', () => {
  const cases = loadCases();
  const run = cli(['--allow-missing', '--summary', CASES_DIR]);
  const lines = run.stdout.trim().split('\n').map((line) => JSON.parse(line));
  const summary = lines.pop().summary;
  const records = cases.filter((c) => !c.kind);
  assert.equal(lines.length, cases.length);
  assert.equal(summary.agree, records.filter((c) => c.expect.result === 'agree').length);
  assert.equal(summary.disagree, records.filter((c) => c.expect.result === 'disagree').length);
  assert.equal(summary.refused, records.filter((c) => c.expect.result === 'refused').length);
  assert.equal(summary.no_record, cases.length - records.length);
  assert.equal(run.status, 1);
  assert.equal(cli(['--allow-missing', '--summary', CASES_DIR]).stdout, run.stdout);
});
