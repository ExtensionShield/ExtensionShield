"""Decide a signal pack the way a new scan does, for tests (phase 7.6).

The hard gates and coverage read the pack, and the decision table decides from
them. Rule results are empty: a test that needs them passes them in. This stands
in for the weighted-score engine the tests called before it was removed.
"""

from types import SimpleNamespace

from extension_shield.scoring import decision_table
from extension_shield.scoring.coverage import evaluate_coverage
from extension_shield.scoring.gates import HardGates

SUBJECT = "sha256:" + "ab" * 32


def decide_pack(pack, manifest=None, rule_results=()):
    gates = HardGates().evaluate_all(pack, manifest)
    coverage = evaluate_coverage(pack)
    decision, findings, observations = decision_table.evaluate(
        extension_id=pack.extension_id or "",
        gate_results=gates,
        rule_results=list(rule_results),
        sast_findings=pack.sast.deduped_findings,
        subject_id=SUBJECT,
        coverage_gaps=list(coverage.gaps),
        analyzed=coverage.analyzed,
    )
    return SimpleNamespace(
        decision=decision.verdict,
        verdict=decision.verdict.value,
        authority=decision.authority,
        reasons=list(decision.reasons),
        insufficient_data=decision.insufficient_data,
        deciding_row=decision.deciding_row,
        gates=gates,
        hard_gates_triggered=[g.gate_id for g in gates if g.triggered and g.decision != "ALLOW"],
        coverage=coverage,
        findings=findings,
    )
