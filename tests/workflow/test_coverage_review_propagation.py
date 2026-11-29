import pytest

from extension_shield.governance.decision_refresh import DECISION_VERSION, recompute_final_decision
from extension_shield.workflow.governance_nodes import governance_node
from tests.scoring.utils import (
    add_vt_detections,
    add_webstore_stats,
    make_min_signal_pack,
    make_test_manifest,
)


@pytest.fixture
def synthetic_workflow(monkeypatch):
    pack = make_min_signal_pack(scan_id="s1a-coverage", extension_id="synthetic-coverage")
    add_vt_detections(pack, malicious_count=0, total_engines=70)
    add_webstore_stats(
        pack, installs=500_000, rating_avg=4.8, rating_count=5000, has_privacy_policy=True
    )
    monkeypatch.setattr(
        "extension_shield.workflow.governance_nodes.SignalPackBuilder.build",
        lambda *args, **kwargs: pack,
    )
    state = {
        "workflow_id": "s1a-coverage",
        "manifest_data": {
            **make_test_manifest(),
            "name": "Synthetic notes helper",
            "description": "A notes organizer",
            "permissions": ["storage"],
        },
    }
    return pack, state


def test_missing_sast_at_80_reaches_the_final_workflow_verdict(synthetic_workflow):
    _, state = synthetic_workflow
    bundle = governance_node(state).update["governance_bundle"]

    scoring = bundle["scoring_v2"]
    assert scoring["overall_score"] == 80
    assert scoring["overall_confidence"] >= 0.5
    assert scoring["decision"] == "NEEDS_REVIEW"
    assert scoring["coverage_review_reasons"] == [scoring["coverage_cap_reason"]]
    decision = bundle["decision"]
    assert decision["final_verdict"] == "NEEDS_REVIEW"
    assert decision["final_reasons"] == scoring["coverage_review_reasons"]
    assert decision["decision_version"] == DECISION_VERSION
    assert recompute_final_decision(bundle) == {
        key: decision[key]
        for key in (
            "final_verdict",
            "final_authority",
            "final_reasons",
            "insufficient_data",
            "decision_version",
        )
    }


def test_fresh_workflow_publishes_baseline_without_using_policy_claims_in_state(synthetic_workflow):
    pack, state = synthetic_workflow
    add_vt_detections(pack, malicious_count=5, total_engines=70)
    state["org_policy"] = {"allow_ids": [pack.extension_id]}

    bundle = governance_node(state).update["governance_bundle"]

    assert bundle["scoring_v2"]["decision"] == "BLOCK"
    assert bundle["scoring_v2"]["coverage_review_reasons"]
    assert bundle["decision"]["final_verdict"] == "BLOCK"
    assert bundle["decision"]["final_authority"] == "hard_gate"
    assert recompute_final_decision(bundle)["final_verdict"] == "BLOCK"


def test_multiple_coverage_reasons_survive_workflow_and_replay(synthetic_workflow):
    pack, state = synthetic_workflow
    pack.sast.scan_error = True

    bundle = governance_node(state).update["governance_bundle"]

    scoring = bundle["scoring_v2"]
    assert scoring["overall_score"] == 65
    assert len(scoring["coverage_review_reasons"]) == 2
    assert all(
        reason in bundle["decision"]["final_reasons"]
        for reason in scoring["coverage_review_reasons"]
    )
    assert recompute_final_decision(bundle)["final_reasons"] == bundle["decision"]["final_reasons"]
