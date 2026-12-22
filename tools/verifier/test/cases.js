'use strict';
// Where the tests find the conformance cases and the policy files, relative to
// the repository (or to a copy that keeps the same layout).

const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..', '..', '..');
const CASES_DIR = path.join(ROOT, 'tests', 'conformance', 'cases');
const POLICY_DIR = path.join(ROOT, 'src', 'extension_shield', 'scoring', 'policy');
const POLICY_VERSIONS = ['0', '1', '2', '3'];
const VERDICT_ORDER = ['ALLOW', 'NEEDS_REVIEW', 'BLOCK'];

function loadCases() {
  return fs
    .readdirSync(CASES_DIR)
    .filter((name) => name.endsWith('.json'))
    .sort()
    .map((name) => JSON.parse(fs.readFileSync(path.join(CASES_DIR, name), 'utf8')));
}

function policyFile(version) {
  return JSON.parse(fs.readFileSync(path.join(POLICY_DIR, `policy-${version}.json`), 'utf8'));
}

function pinnedVersion(record) {
  return record.pins.policy.version.split('+', 1)[0];
}

function byCode(a, b) {
  const x = Array.from(a);
  const y = Array.from(b);
  for (let i = 0; i < Math.min(x.length, y.length); i += 1) {
    const d = x[i].codePointAt(0) - y[i].codePointAt(0);
    if (d !== 0) return d;
  }
  return x.length - y.length;
}

function matchOrder(m) {
  return [m.check_id, m.file_path || '', m.line_number === null || m.line_number === undefined ? -1 : m.line_number, m.severity || ''];
}

function compareTuples(a, b) {
  for (let i = 0; i < a.length; i += 1) {
    if (typeof a[i] === 'number' && typeof b[i] === 'number') {
      if (a[i] !== b[i]) return a[i] - b[i];
    } else {
      const d = byCode(String(a[i]), String(b[i]));
      if (d !== 0) return d;
    }
  }
  return 0;
}

/** A case's inputs with one more of each input in `adds`, as tests/conformance/build_cases.py adds them. */
function withAddition(given, adds) {
  const out = JSON.parse(JSON.stringify(given));
  for (const gate of adds.gates || []) {
    const same = out.gates.find((g) => g.gate_id === gate.gate_id);
    if (same) {
      for (const [code, items] of Object.entries(gate.conditions)) {
        same.conditions[code] = [...new Set([...(same.conditions[code] || []), ...items])].sort(byCode);
      }
    } else {
      out.gates = [...out.gates, JSON.parse(JSON.stringify(gate))].sort((a, b) => byCode(a.gate_id, b.gate_id));
    }
  }
  out.rules = [...out.rules, ...(adds.rules || [])].sort((a, b) => byCode(a.rule_id, b.rule_id));
  out.code_matches = [...out.code_matches, ...(adds.code_matches || [])].sort((a, b) =>
    compareTuples(matchOrder(a), matchOrder(b)),
  );
  out.coverage.gaps = [...out.coverage.gaps, ...(adds.gaps || [])];
  return out;
}

module.exports = {
  CASES_DIR,
  POLICY_DIR,
  POLICY_VERSIONS,
  ROOT,
  VERDICT_ORDER,
  loadCases,
  pinnedVersion,
  policyFile,
  withAddition,
};
