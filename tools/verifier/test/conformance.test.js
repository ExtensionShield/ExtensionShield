'use strict';
// The verifier against the public conformance cases in tests/conformance/cases/.
// tests/conformance/test_conformance_cases.py checks the same files against the
// scanner, so a case that passes in both is one where the two agree.

const assert = require('node:assert/strict');
const { describe, test } = require('node:test');

const v = require('../verifier');
const { POLICY_VERSIONS, VERDICT_ORDER, loadCases, pinnedVersion, policyFile, withAddition } = require('./cases');

const CASES = loadCases();
const RECORD_CASES = CASES.filter((c) => !c.kind);
const AGREE = RECORD_CASES.filter((c) => c.expect.result === 'agree');
const GRADES = CASES.filter((c) => c.kind === 'grades');
const ADDITIONS = CASES.find((c) => c.kind === 'additions');
const byName = new Map(CASES.map((c) => [c.conformance_case, c]));

describe('each record case', () => {
  for (const c of RECORD_CASES) {
    test(c.conformance_case, () => {
      const result = v.verify(c.evidence_record);
      assert.equal(result.result, c.expect.result, JSON.stringify(result.differences || result.refusal));
      if (c.expect.result === 'agree') {
        assert.deepEqual(result.differences, []);
        assert.equal(result.derived.verdict, c.expect.verdict);
        assert.equal(result.derived.deciding_row, c.expect.deciding_row);
      } else if (c.expect.result === 'disagree') {
        assert.deepEqual(result.differences.map((d) => d.path).sort(), [...c.expect.differences].sort());
      } else {
        assert.equal(result.refusal.code, c.expect.refusal);
      }
    });
  }
});

describe('each grade case', () => {
  for (const c of GRADES) {
    test(c.conformance_case, () => {
      const policy = policyFile(c.policy.version.split('+')[0]);
      assert.equal(v.policyVersion(policy), c.policy.version);
      assert.equal(policy.asserted_max, c.asserted_max);
      for (const cell of c.cells) {
        assert.equal(v.gradeCell(policy, cell.impact, cell.basis), cell.level, `${cell.impact}/${cell.basis}`);
      }
      for (const g of c.grades) {
        assert.deepEqual(v.grade(g.claim, g.basis, policy), { level: g.level, grant: g.grant }, `${g.claim} ${g.basis}`);
        assert.equal(v.decidedLevel(g.claim, g.basis, policy), g.counted, `${g.claim} ${g.basis}`);
      }
    });
  }
});

describe('what the cases cover', () => {
  test('every row, R1 to R6, decides some case', () => {
    const rows = new Set(AGREE.map((c) => c.expect.deciding_row));
    assert.deepEqual([...rows].sort(), ['R1', 'R2', 'R3', 'R4', 'R5', 'R6']);
  });

  test('the case where an exception accepts a violation is marked undecided (ADR 0006 D4)', () => {
    const c = byName.get('row-r2-exception-against-violation');
    assert.equal(c.expect.deciding_row, 'R2');
    assert.ok(c.evidence_record.decision.assessments.some((a) => a.level === 'violation'));
    assert.match(c.undecided, /D4/);
  });

  test('every claim of every policy is derived by some case', () => {
    for (const version of POLICY_VERSIONS) {
      const policy = policyFile(version);
      const seen = new Set(
        AGREE.filter((c) => pinnedVersion(c.evidence_record) === version)
          .flatMap((c) => c.evidence_record.findings.map((f) => (f.claim.startsWith('rulepack.') ? f.claim.split(':')[0] : f.claim))),
      );
      const registered = [...Object.keys(policy.claims), ...Object.keys(policy.rulepack).map((k) => `rulepack.${k}`)];
      assert.deepEqual(registered.filter((claim) => !seen.has(claim)), [], `policy ${version}`);
    }
  });

  test('each basis is reached: the bases a record can hold by record cases, the rest by grade cases', () => {
    const recorded = new Set(AGREE.flatMap((c) => c.evidence_record.findings.map((f) => f.basis)));
    for (const basis of ['declared', 'static_indicator', 'static_flow']) assert.ok(recorded.has(basis), basis);
    for (const g of GRADES) {
      const graded = new Set(g.grades.map((x) => x.basis));
      for (const basis of [...v.BASES, 'asserted']) assert.ok(graded.has(basis), `${g.conformance_case} ${basis}`);
      assert.ok(g.grades.filter((x) => x.basis === 'asserted').every((x) => x.level === g.asserted_max && !x.grant));
    }
  });

  test('coverage complete, partial and none are each reached', () => {
    const states = new Set(AGREE.flatMap((c) => c.evidence_record.decision.assessments.map((a) => a.coverage)));
    assert.deepEqual([...states].sort(), ['complete', 'none', 'partial']);
  });
});

describe('monotonicity', () => {
  test('the monotonic family never lowers the verdict', () => {
    const family = AGREE.filter((c) => c.family && c.family.name === 'monotonic').sort((a, b) => a.family.step - b.family.step);
    assert.ok(family.length >= 5);
    const ranks = family.map((c) => VERDICT_ORDER.indexOf(c.expect.verdict));
    assert.deepEqual(ranks, [...ranks].sort((a, b) => a - b));
  });

  test('no addition lowers a verdict, and each result is what the scanner decided', () => {
    const additions = new Map(ADDITIONS.additions.map((a) => [a.name, a.adds]));
    assert.ok(ADDITIONS.results.length >= 100);
    for (const r of ADDITIONS.results) {
      const base = byName.get(r.case);
      const record = base.evidence_record;
      const derived = v.decide(withAddition(record.inputs, additions.get(r.addition)), policyFile(pinnedVersion(record)));
      const where = `${r.case} + ${r.addition}`;
      assert.equal(derived.decision.verdict, r.verdict, where);
      assert.equal(derived.decision.deciding_row, r.deciding_row, where);
      assert.ok(VERDICT_ORDER.indexOf(r.verdict) >= VERDICT_ORDER.indexOf(base.expect.verdict), where);
    }
  });
});

// --- the mutation check: every cell and every row is held by at least one case ------

const LEVEL_DIFFERENCES = (record, derived) =>
  v.differences(record, derived).filter((d) => d.path !== 'decision.policy_version');

function recordCaseFails(c, policy, rows) {
  try {
    return LEVEL_DIFFERENCES(c.evidence_record, v.decide(c.evidence_record.inputs, policy, rows)).length > 0;
  } catch (err) {
    if (err instanceof v.Refused) return true;
    throw err;
  }
}

function additionFails(r, policy, rows) {
  const base = byName.get(r.case);
  const adds = ADDITIONS.additions.find((a) => a.name === r.addition).adds;
  try {
    const d = v.decide(withAddition(base.evidence_record.inputs, adds), policy, rows).decision;
    return d.verdict !== r.verdict || d.deciding_row !== r.deciding_row;
  } catch (err) {
    if (err instanceof v.Refused) return true;
    throw err;
  }
}

function gradeCaseFails(g, policy) {
  if (policy.asserted_max !== g.asserted_max) return true;
  if (g.cells.some((cell) => v.gradeCell(policy, cell.impact, cell.basis) !== cell.level)) return true;
  return g.grades.some((x) => {
    try {
      const got = v.grade(x.claim, x.basis, policy);
      return got.level !== x.level || got.grant !== x.grant || v.decidedLevel(x.claim, x.basis, policy) !== x.counted;
    } catch (err) {
      if (err instanceof v.Refused) return true;
      throw err;
    }
  });
}

describe('mutation check', () => {
  for (const version of POLICY_VERSIONS) {
    test(`changing any one grading cell of policy ${version} fails a case`, (t) => {
      const policy = policyFile(version);
      const records = AGREE.filter((c) => pinnedVersion(c.evidence_record) === version);
      const additions = ADDITIONS.results.filter((r) => pinnedVersion(byName.get(r.case).evidence_record) === version);
      const grades = GRADES.find((g) => g.policy.version.split('+')[0] === version);
      let mutants = 0;
      let byRecords = 0;
      const survivors = [];
      for (const [impact, row] of Object.entries(policy.grading)) {
        for (const basis of v.BASES) {
          for (const level of v.LEVELS.filter((l) => l !== row[basis])) {
            const mutant = structuredClone(policy);
            mutant.grading[impact][basis] = level;
            mutants += 1;
            const invalid = v.policyProblems(mutant).length > 0;
            const records_ = records.some((c) => recordCaseFails(c, mutant)) || additions.some((r) => additionFails(r, mutant));
            if (records_) byRecords += 1;
            if (!invalid && !records_ && !gradeCaseFails(grades, mutant)) survivors.push(`${impact}/${basis}=${level}`);
          }
        }
      }
      t.diagnostic(`policy ${version}: ${mutants} cell changes; record cases alone fail on ${byRecords}`);
      assert.deepEqual(survivors, []);
    });

    test(`changing the assertion cap of policy ${version} fails a case`, () => {
      const policy = policyFile(version);
      const grades = GRADES.find((g) => g.policy.version.split('+')[0] === version);
      for (const level of v.LEVELS.filter((l) => l !== policy.asserted_max)) {
        const mutant = structuredClone(policy);
        mutant.asserted_max = level;
        assert.ok(v.policyProblems(mutant).length > 0 || gradeCaseFails(grades, mutant), level);
      }
    });
  }

  test('changing any one verdict row fails a case', (t) => {
    const mutants = [];
    v.ROWS.forEach((row, i) => {
      for (const verdict of VERDICT_ORDER.filter((x) => x !== row.verdict)) {
        mutants.push([`${row.row} gives ${verdict}`, v.ROWS.map((r, j) => (j === i ? { ...r, verdict } : r))]);
      }
      mutants.push([`${row.row} names another authority`, v.ROWS.map((r, j) => (j === i ? { ...r, authority: 'changed' } : r))]);
      mutants.push([`${row.row} removed`, v.ROWS.filter((_, j) => j !== i)]);
      if (i + 1 < v.ROWS.length) {
        const swapped = [...v.ROWS];
        [swapped[i], swapped[i + 1]] = [swapped[i + 1], swapped[i]];
        mutants.push([`${row.row} after ${v.ROWS[i + 1].row}`, swapped]);
      }
    });
    const policies = new Map(POLICY_VERSIONS.map((ver) => [ver, policyFile(ver)]));
    const survivors = mutants
      .filter(([, rows]) => !AGREE.some((c) => recordCaseFails(c, policies.get(pinnedVersion(c.evidence_record)), rows)))
      .map(([what]) => what);
    t.diagnostic(`${mutants.length} row changes`);
    assert.deepEqual(survivors, []);
  });

  test('a policy whose text gives a row another verdict is refused', () => {
    for (const version of POLICY_VERSIONS) {
      for (const row of v.ROWS) {
        for (const verdict of VERDICT_ORDER.filter((x) => x !== row.verdict)) {
          const mutant = policyFile(version);
          mutant.rows[row.row] = mutant.rows[row.row].replace(/-> \w+/, `-> ${verdict}`);
          assert.ok(v.policyProblems(mutant).length > 0, `${version} ${row.row} ${verdict}`);
        }
      }
    }
  });
});
