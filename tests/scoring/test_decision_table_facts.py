"""Each stored finding names what it rests on, without changing any decision.

Code findings keep their file:line examples. Manifest and listing findings name
the permission, host or listing fact the gate saw; a policy rule finding names
what the rule's condition matched.
"""

from extension_shield.scoring import decision_table as dt
from extension_shield.scoring.gates import GateResult

SUBJECT = "sha256:" + "cd" * 32


def _gate(gate_id, **conditions):
    return GateResult(
        gate_id=gate_id,
        decision="WARN",
        triggered=True,
        confidence=0.8,
        conditions={k: list(v) for k, v in conditions.items()},
    )


class _Rule:
    def __init__(self, rule_id, matched=(), finding=""):
        self.rule_id, self.verdict, self.advisory = rule_id, "NEEDS_REVIEW", False
        self.evidence_refs = []
        self.matched = list(matched)
        self.finding = finding


EXPOSURE = _gate(
    "SENSITIVE_EXFIL",
    sensitive_permission=["tabs"],
    network_permission=["broad host access"],
    exposure=["2 of 3"],
)


def _record(gates=(), rules=()):
    decision, findings, observations = dt.evaluate(
        extension_id="b" * 32,
        gate_results=list(gates),
        rule_results=list(rules),
        sast_findings=[],
        subject_id=SUBJECT,
        coverage_gaps=[],
    )
    return decision, dt.summarize(decision, findings, observations, rule_results=list(rules))


def _by_claim(record):
    return {row["claim"]: row for row in record["findings"]}


def test_manifest_findings_name_their_facts():
    _, record = _record([EXPOSURE])
    rows = _by_claim(record)

    assert rows["sensitive_permission"]["facts"] == [{"source": "manifest", "item": "tabs"}]
    assert rows["network_permission"]["facts"] == [
        {"source": "manifest", "item": "broad host access"}
    ]
    # A derived finding names the facts of its inputs.
    assert rows["undisclosed_data_exposure"]["facts"] == [
        {"source": "manifest", "item": "broad host access"},
        {"source": "manifest", "item": "tabs"},
    ]


def test_listing_fact_is_named():
    gate = _gate("SENSITIVE_EXFIL", sensitive_permission=["tabs"], no_privacy_policy=["privacy policy"])
    _, record = _record([gate])
    assert _by_claim(record)["no_privacy_policy"]["facts"] == [
        {"source": "store listing", "item": "privacy policy"}
    ]


def test_rule_finding_names_what_matched_and_never_its_rule_id():
    rule = _Rule("CWS_LIMITED_USE::R6", matched=["manifest.permissions includes unlimitedStorage"])
    _, record = _record(rules=[rule])
    row = _by_claim(record)["rulepack.review:CWS_LIMITED_USE::R6"]

    assert row["facts"] == [
        {"source": "policy rule", "item": "manifest.permissions includes unlimitedStorage"}
    ]


def test_rule_finding_carries_its_sentence_and_gate_findings_none():
    rule = _Rule("CWS_LIMITED_USE::R6", finding="Asks for unlimited storage")
    decision, record = _record([EXPOSURE], [rule])
    rows = _by_claim(record)

    assert rows["rulepack.review:CWS_LIMITED_USE::R6"]["title"] == "Asks for unlimited storage"
    assert rows["sensitive_permission"]["title"] is None
    assert "Asks for unlimited storage" in decision.reasons


def test_rule_without_a_match_record_has_no_facts():
    rule = _Rule("CWS_LIMITED_USE::R6")
    _, record = _record(rules=[rule])
    assert _by_claim(record)["rulepack.review:CWS_LIMITED_USE::R6"]["facts"] == []


def test_facts_change_no_decision():
    rule = _Rule("CWS_LIMITED_USE::R6", matched=["anything"])
    decision, with_facts = _record([EXPOSURE], [rule])
    plain_decision, findings, observations = dt.evaluate(
        extension_id="b" * 32,
        gate_results=[EXPOSURE],
        rule_results=[rule],
        sast_findings=[],
        subject_id=SUBJECT,
        coverage_gaps=[],
    )
    without = dt.summarize(plain_decision, findings, observations)

    strip = lambda rec: {
        **rec,
        "findings": [{k: v for k, v in r.items() if k not in ("facts", "title")} for r in rec["findings"]],
    }
    assert strip(with_facts) == strip(without)
    assert decision.verdict == plain_decision.verdict
