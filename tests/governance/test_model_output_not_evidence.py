"""Nothing a model wrote becomes evidence, and older reports that hold such text still replay.

The governance step reads no model-written field: an opinion about a
permission, a risk level or text a model wrote about the code or the listing, a
narrated summary or section text. Changing them changes nothing it stores.

Reports stored before narration moved after the decision can hold a model's
answers inside their evidence. ``fixtures/report_stored_with_model_answers.json``
is one, for a synthetic extension. It must still load, replay to its decision
and be served with what it saved.
"""

import copy
import json
from pathlib import Path

import pytest

from extension_shield.api.payload_helpers import refresh_governance_decision
from extension_shield.governance.retired_evidence import is_retired_evidence
from extension_shield.workflow.governance_nodes import governance_node
from scripts.scoring import evidence_bundles as eb
from tests.scoring.test_evidence_bundles import BLOCK_STATE, REVIEW_STATE

STORED = Path(__file__).parent / "fixtures" / "report_stored_with_model_answers.json"
CLOCK = {"created_at", "triggered_at", "timestamp", "extracted_at"}
OPINION = "Model opinion"


def _without_clock(value):
    if isinstance(value, dict):
        return {key: _without_clock(child) for key, child in value.items() if key not in CLOCK}
    if isinstance(value, list):
        return [_without_clock(child) for child in value]
    return value


def _decided(state):
    """What the governance step stores for a scan, without its clock readings."""
    update = governance_node(copy.deepcopy(state)).update
    assert update["governance_verdict"] in ("ALLOW", "NEEDS_REVIEW", "BLOCK")
    return _without_clock(json.loads(json.dumps(update, default=str)))


def _with_a_models_answers(state, alarming):
    """The analyzer results as a scan stored them when a model answered."""
    state = copy.deepcopy(state)
    results = state["analysis_results"]
    permissions = results["permissions_analysis"]
    permissions["permissions_details"] = {
        name: {
            "is_reasonable": not alarming,
            "justification_reasoning": f"{OPINION}: {name} "
            + ("is not needed here." if alarming else "fits the stated purpose."),
        }
        for name in permissions["permissions"]
    }
    permissions["permissions_analysis"] = f"{OPINION}: a summary of the permissions."
    level = "HIGH" if alarming else "LOW"
    results["javascript_analysis"]["sast_analysis"] = f"[RISK: {level}] {OPINION}: about the code."
    results["webstore_analysis"] = {
        "webstore_analysis": f"Listing review\n - Overall Risk Level: {level.lower()}\n"
        f" - Summary: {OPINION}: reviews mention malware, a scam and phishing.\n"
    }
    text = {"one_liner": f"{OPINION}: about the extension.", "verdict": "BLOCK"}
    results["impact_analysis"] = {
        "data_access": {"risk_level": level, "bullets": [text["one_liner"]]}
    }
    results["summary"] = results["executive_summary"] = text
    results["layer_details"] = {"security": text}
    state["narration"] = {"verdict": "BLOCK", "executive_summary": text, "layer_details": None}
    return state


@pytest.mark.parametrize("state", [REVIEW_STATE, BLOCK_STATE], ids=["review", "block"])
@pytest.mark.parametrize("alarming", [True, False], ids=["alarming", "reassuring"])
def test_a_models_answers_change_nothing_the_governance_step_stores(state, alarming):
    """Signal pack, facts, evidence index, signals, gates, rules, coverage and decision."""
    plain = _decided(state)
    answered = _decided(_with_a_models_answers(state, alarming))

    assert answered == plain
    assert OPINION not in json.dumps(answered)


# --- a stored report that holds a model's answers -----------------------------------


def _stored():
    return json.loads(STORED.read_text(encoding="utf-8"))


def _record(row):
    """The stored report in the form the replay tool reads."""
    return {
        "bundle_format": eb.BUNDLE_FORMAT,
        "extension_id": row["extension_id"],
        "manifest": row["manifest"],
        "governance_bundle": row["governance_bundle"],
        "shadow_decisions": row["shadow_decisions"],
    }


def test_the_stored_report_holds_a_models_answers_in_its_evidence():
    """What the fixture is for: it must keep the older shape."""
    bundle = _stored()["governance_bundle"]
    pack, facts = bundle["signal_pack"], bundle["facts"]["security_findings"]

    assert pack["permissions"]["unreasonable_permissions"] == ["storage", "nativeMessaging"]
    assert all(
        OPINION in row["justification"] for row in pack["permissions"]["permission_analysis"]
    )
    assert pack["webstore_reviews"]["keyword_hits"] == {"malware": 1, "scam": 1}
    assert OPINION in facts["webstore_analysis"] and facts["webstore_risk_level"] == "high"
    opinions = [
        item["evidence_id"]
        for item in bundle["evidence_index"]["evidence"].values()
        if item["provenance"].startswith("Permission:")
    ]
    assert len(opinions) == 2
    # Some rule results cite those items.
    cited = [
        r for r in bundle["rule_results"]["rule_results"] if set(r["evidence_refs"]) & set(opinions)
    ]
    assert cited
    review = [
        f for f in bundle["decision_table"]["findings"] if f["claim"].startswith("rulepack.review")
    ]
    assert {f["basis"] for f in review} == {"static_indicator"}


def test_the_stored_report_replays_to_its_decision():
    record = _record(_stored())

    replayed = eb.replay_record(record)

    # Decided under policy version 0; the replay names the policy it ran under.
    stored = eb.stored_view(record)
    differences = eb.compare(stored, replayed)
    assert set(differences) <= {"decision.policy_version", "shadow.models", "rules"}
    # The rules differ only by the ones removed since the report was stored.
    assert replayed["rules"] == [row for row in stored["rules"] if not is_retired_evidence(row[0])]
    assert replayed["decision"]["final_verdict"] == "BLOCK"
    assert replayed["decision"]["deciding_row"] == "R3"


def test_the_stored_report_is_served_with_its_decision_and_its_saved_evidence():
    row = _stored()
    served = copy.deepcopy(row)

    refresh_governance_decision(served, detail=True)

    stored, decision = row["governance_bundle"]["decision"], served["governance_bundle"]["decision"]
    assert "replay_status" not in decision
    for field in ("final_verdict", "final_authority", "final_reasons", "deciding_row"):
        assert decision[field] == stored[field]
    assert served["final_verdict"] == "BLOCK"
    assert [(a["dimension"], a["level"], a["coverage"]) for a in decision["assessments"]] == [
        (a["dimension"], a["level"], a["coverage"]) for a in stored["assessments"]
    ]
    # What the scan saved is served as it was saved.
    for part in ("signal_pack", "facts", "signals", "evidence_index"):
        assert served["governance_bundle"][part] == row["governance_bundle"][part]
    assert served["permissions_analysis"] == row["permissions_analysis"]
