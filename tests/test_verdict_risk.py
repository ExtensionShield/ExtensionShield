from extension_shield.utils.verdict_risk import (
    coherent_risk_level,
    resolve_authoritative_verdict,
)


def test_coherent_risk_level_truth_table():
    assert coherent_risk_level("BLOCK", "low") == "high"
    assert coherent_risk_level("BLOCK", "none") == "high"
    assert coherent_risk_level("BLOCK", "medium") == "high"
    assert coherent_risk_level("BLOCK", "high") == "high"
    assert coherent_risk_level("BLOCK", "critical") == "critical"

    assert coherent_risk_level("NEEDS_REVIEW", "low") == "medium"
    assert coherent_risk_level("NEEDS_REVIEW", "none") == "medium"
    assert coherent_risk_level("NEEDS_REVIEW", "medium") == "medium"
    assert coherent_risk_level("NEEDS_REVIEW", "high") == "high"

    assert coherent_risk_level("ALLOW", "low") == "low"
    assert coherent_risk_level(None, "low") == "low"


def test_resolve_authoritative_verdict_order():
    assert resolve_authoritative_verdict({"final_verdict": "BLOCK"}) == "BLOCK"
    assert resolve_authoritative_verdict({"governance_verdict": "needs_review"}) == "NEEDS_REVIEW"
    assert (
        resolve_authoritative_verdict(
            {"governance_bundle": {"decision": {"final_verdict": "block"}}}
        )
        == "BLOCK"
    )
    assert resolve_authoritative_verdict({"scoring_v2": {"decision": "allow"}}) == "ALLOW"


def test_nested_governance_precedes_conflicting_aliases_and_scoring():
    from extension_shield.utils.verdict_risk import resolve_authoritative_decision

    result = resolve_authoritative_decision(
        {
            "final_verdict": "ALLOW",
            "governance_verdict": "ALLOW",
            "decision_authority": "score_pass",
            "scoring_v2": {"decision": "ALLOW", "decision_authority": "score_pass"},
            "governance_bundle": {
                "decision": {
                    "final_verdict": "BLOCK",
                    "final_authority": "hard_gate",
                    "final_reasons": ["Baseline gate"],
                },
            },
        }
    )

    assert (result.verdict, result.authority, result.reasons) == (
        "BLOCK",
        "hard_gate",
        ("Baseline gate",),
    )


def test_persisted_summary_bundle_precedes_flat_alias_and_invalid_values_are_skipped():
    assert (
        resolve_authoritative_verdict(
            {
                "governance_bundle": {"decision": {"final_verdict": "ERROR", "verdict": "BLOCK"}},
                "final_verdict": "ALLOW",
                "summary": {"governance_bundle": {"decision": {"final_verdict": "NEEDS_REVIEW"}}},
            }
        )
        == "NEEDS_REVIEW"
    )
    assert (
        resolve_authoritative_verdict({"final_verdict": "ERROR", "decision_v2": " allow "})
        == "ALLOW"
    )
    assert (
        resolve_authoritative_verdict({"governance_bundle": {"decision": {"verdict": "BLOCK"}}})
        is None
    )


def test_legacy_governance_verdict_does_not_borrow_scoring_authority():
    from extension_shield.utils.verdict_risk import resolve_authoritative_decision

    result = resolve_authoritative_decision(
        {
            "governance_verdict": "NEEDS_REVIEW",
            "scoring_v2": {"decision": "ALLOW", "decision_authority": "score_pass"},
            "decision_authority": "score_pass",
        }
    )
    assert result.verdict == "NEEDS_REVIEW"
    assert result.authority is None
