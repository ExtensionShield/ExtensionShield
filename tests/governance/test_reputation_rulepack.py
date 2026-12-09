"""
Regression tests for D6/D7: the ChromeStats reputation signal (CHROMESTATS_RISK)
was emitted by the signal extractor but consumed by no rule, so an elevated
ChromeStats risk could not influence the governance verdict (and a
chromestats-risk-only extension could clear as ALLOW).

ENTERPRISE_GOV_BASELINE::R11 consumes CHROMESTATS_RISK and reports it for
review. It is advisory (ADR 0006 §8): a reviewer sees it, but a third-party
reputation rating never decides a verdict.
"""

from pathlib import Path

from extension_shield.governance.rules_engine import RulesEngine

RULEPACKS_DIR = (
    Path(__file__).parent.parent.parent
    / "src" / "extension_shield" / "governance" / "rulepacks"
)


def _eval(signals):
    rulepacks, errors = RulesEngine.load_rulepacks_with_report(str(RULEPACKS_DIR))
    assert errors == [], f"rulepack validation errors: {errors}"
    engine = RulesEngine(rulepacks)
    return engine.evaluate(
        scan_id="t",
        facts={},
        signals=signals,
        store_listing={},
        context={"rulepacks": ["ENTERPRISE_GOV_BASELINE"]},
    )


def _verdict_for(results, rule_id):
    for r in results.rule_results:
        if r.rule_id == rule_id:
            return r.verdict
    return None


def _rule(results, rule_id):
    return next(r for r in results.rule_results if r.rule_id == rule_id)


def test_chromestats_risk_signal_triggers_review_rule():
    results = _eval(
        [{"type": "CHROMESTATS_RISK", "evidence_refs": [], "confidence": 0.8, "severity": "high"}]
    )
    assert _verdict_for(results, "ENTERPRISE_GOV_BASELINE::R11") == "NEEDS_REVIEW"
    assert _rule(results, "ENTERPRISE_GOV_BASELINE::R11").advisory is True


def test_no_chromestats_signal_does_not_trigger_rule():
    results = _eval([{"type": "SOMETHING_ELSE", "evidence_refs": []}])
    assert _verdict_for(results, "ENTERPRISE_GOV_BASELINE::R11") == "ALLOW"


def test_rulepack_still_valid_after_new_rule():
    rulepacks, errors = RulesEngine.load_rulepacks_with_report(str(RULEPACKS_DIR))
    assert errors == []
    ids = {rp.get("rulepack_id") for rp in rulepacks}
    assert "ENTERPRISE_GOV_BASELINE" in ids


def test_a_chromestats_rating_alone_decides_neither_verdict():
    """A package that is otherwise clean stays ALLOW on both paths with R11 firing."""
    from extension_shield.scoring import decision_table as dt
    from extension_shield.scoring.decision import resolve
    from extension_shield.scoring.models import Decision

    results = _eval(
        [{"type": "CHROMESTATS_RISK", "evidence_refs": [], "confidence": 0.8, "severity": "high"}]
    )
    r11 = _rule(results, "ENTERPRISE_GOV_BASELINE::R11")
    assert r11.verdict == "NEEDS_REVIEW"

    table, _, _ = dt.evaluate(
        extension_id="a" * 32,
        gate_results=[],
        rule_results=[r11],
        sast_findings=[],
        subject_id="sha256:" + "ab" * 32,
        coverage_gaps=[],
    )
    assert (table.verdict, table.deciding_row) == (Decision.ALLOW, "R6")

    # The live path takes rulepack review reasons the way governance_node does.
    review_reasons = [
        r.recommended_action
        for r in [r11]
        if r.verdict == "NEEDS_REVIEW" and not getattr(r, "advisory", False)
    ]
    live = resolve(
        overall_score=96,
        security_score=93,
        privacy_score=95,
        governance_score=100,
        baseline_review_reasons=review_reasons,
    )
    assert live.verdict == Decision.ALLOW
