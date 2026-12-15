"""A policy rule that holds records what satisfied it, not "Condition matched"."""

from extension_shield.governance.rules_engine import ConditionEvaluator, RulesEngine

SIGNALS = [
    {"type": "SENSITIVE_API", "description": "Sensitive APIs detected: tabCapture"},
    {"type": "HOST_PERMS_BROAD", "description": "Broad host permissions detected: *://*/*"},
]
CONTEXT = {
    "manifest": {"permissions": ["tabs", "tabCapture"]},
    "facts": {"host_access_patterns": ["*://*/*"]},
    "signals": SIGNALS,
    "extraction": {"status": "ok"},
    "declared_data_categories": [],
    "declared_third_parties": [],
    "privacy_policy_url": None,
}


def explain(condition):
    evaluator = ConditionEvaluator()
    assert evaluator.evaluate(condition, CONTEXT)
    return evaluator.explain(condition, CONTEXT)


def test_or_names_only_the_branch_that_held():
    condition = (
        'manifest.permissions contains "webRequest" OR manifest.permissions contains '
        '"webRequestBlocking" OR signals contains type="SENSITIVE_API"'
    )
    assert explain(condition) == ["Sensitive APIs detected: tabCapture"]


def test_and_names_every_part():
    condition = 'extraction.status == "ok" AND signals contains type="SENSITIVE_API" AND declared_data_categories is empty'
    assert explain(condition) == [
        "the store listing was read",
        "Sensitive APIs detected: tabCapture",
        "the listing declares no data categories",
    ]


def test_manifest_and_host_terms():
    assert explain('manifest.permissions contains "tabs"') == ["permissions includes tabs"]
    assert explain('facts.host_access_patterns contains "*://*/*"') == ["host access includes *://*/*"]


def test_negation_is_worded():
    assert explain('NOT (signals contains type="DATAFLOW_TRACE")') == ["no DATAFLOW_TRACE signal"]
    assert explain("NOT (privacy_policy_url is not empty)") == ["no privacy policy link"]
    assert explain("privacy_policy_url is empty") == ["no privacy policy link"]


def test_explain_never_changes_the_result():
    evaluator = ConditionEvaluator()
    condition = 'signals contains type="SENSITIVE_API" AND declared_third_parties is empty'
    before = evaluator.evaluate(condition, CONTEXT)
    evaluator.explain(condition, CONTEXT)
    assert evaluator.evaluate(condition, CONTEXT) == before


def _rule(condition, rule_id="T::R1"):
    return {"rule_id": rule_id, "condition": condition, "verdict": "NEEDS_REVIEW", "recommended_action": "x"}


def test_a_failing_description_never_changes_the_verdict(monkeypatch):
    engine = RulesEngine.__new__(RulesEngine)
    engine.evaluator = ConditionEvaluator()

    def broken(*_args, **_kwargs):
        raise RuntimeError("cannot describe")

    monkeypatch.setattr(engine.evaluator, "explain", broken)
    rule = {**_rule('signals contains type="SENSITIVE_API"'), "verdict": "BLOCK"}
    result = engine._evaluate_rule(rule, CONTEXT, "T")

    assert result.verdict == "BLOCK"
    assert result.matched == []
    assert result.explanation == "Condition matched. Verdict: BLOCK"


def test_rule_result_carries_matched_facts():
    engine = RulesEngine.__new__(RulesEngine)
    engine.evaluator = ConditionEvaluator()
    held = engine._evaluate_rule(_rule('signals contains type="SENSITIVE_API"'), CONTEXT, "T")
    missed = engine._evaluate_rule(_rule('signals contains type="OBFUSCATION"'), CONTEXT, "T")

    assert held.verdict == "NEEDS_REVIEW"
    assert held.matched == ["Sensitive APIs detected: tabCapture"]
    assert held.explanation == "Matched: Sensitive APIs detected: tabCapture. Verdict: NEEDS_REVIEW"
    assert missed.verdict == "ALLOW"
    assert missed.matched == []
