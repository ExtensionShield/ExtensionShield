"""Verify that coverage review reasons survive governance workflow and replay."""

import json
from pathlib import Path

import pytest

from extension_shield.governance.decision_refresh import DECISION_VERSION, recompute_final_decision
from extension_shield.workflow.governance_nodes import governance_node
from tests.scoring.utils import (
    add_network_analysis,
    add_sast_findings,
    add_webstore_stats,
    make_min_signal_pack,
    make_test_manifest,
)


@pytest.fixture(name="synthetic_workflow")
def workflow_fixture(monkeypatch):
    """Build a synthetic scan with incomplete analyzer coverage."""
    pack = make_min_signal_pack(scan_id="s1a-coverage", extension_id="synthetic-coverage")
    add_network_analysis(pack)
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


def test_missing_sast_at_80_reaches_the_final_workflow_verdict(synthetic_workflow, decision_mode):
    """Keep the 80-point review decision aligned with the shared example."""
    _, state = synthetic_workflow
    bundle = governance_node(state).update["governance_bundle"]

    scoring = bundle["scoring_v2"]
    assert scoring["overall_score"] == 80
    assert scoring["overall_confidence"] >= 0.5
    assert scoring["decision"] == "NEEDS_REVIEW"
    assert scoring["coverage_review_reasons"] == [scoring["coverage_cap_reason"]]
    decision = bundle["decision"]
    example = json.loads(
        (Path(__file__).parents[1] / "fixtures/consumer_verdicts.json").read_text()
    )[0]
    assert example["id"] == "coverage_at_80"
    expected_scoring = example["payload"]["scoring_v2"]
    for field in (
        "overall_score",
        "coverage_cap_applied",
        "coverage_review_reasons",
    ):
        assert scoring[field] == expected_scoring[field]
    expected_decision = example["payload"]["governance_bundle"]["decision"]
    # The shared example was decided by a score threshold; the table reaches the
    # same verdict and reasons from the coverage gap.
    authority = "table_coverage" if decision_mode else "score_threshold"
    assert {key: decision[key] for key in expected_decision} == {
        **expected_decision, "final_authority": authority
    }
    assert decision["final_verdict"] == "NEEDS_REVIEW"
    assert decision["final_reasons"] == scoring["coverage_review_reasons"]
    assert decision["decision_version"] == DECISION_VERSION
    # The weighted-score chain (recomputed directly, whatever the mode) agrees on
    # the verdict and reasons.
    weighted = recompute_final_decision(bundle)
    assert weighted["final_authority"] == "score_threshold"
    for key in ("final_verdict", "final_reasons", "decision_version"):
        assert weighted[key] == decision[key]


def test_fresh_workflow_publishes_baseline_without_using_policy_claims_in_state(
    synthetic_workflow, decision_mode
):
    """Keep the baseline hard-gate block despite an untrusted policy claim."""
    pack, state = synthetic_workflow
    add_sast_findings(pack, n=3, severity="CRITICAL")
    pack.network.enabled = False
    state["org_policy"] = {"allow_ids": [pack.extension_id]}

    bundle = governance_node(state).update["governance_bundle"]

    assert bundle["scoring_v2"]["decision"] == "BLOCK"
    assert bundle["scoring_v2"]["coverage_review_reasons"]
    assert bundle["decision"]["final_verdict"] == "BLOCK"
    assert bundle["decision"]["final_authority"] == (
        "table_violation" if decision_mode else "hard_gate"
    )
    assert recompute_final_decision(bundle)["final_verdict"] == "BLOCK"


def test_multiple_coverage_reasons_survive_workflow_and_replay(synthetic_workflow, decision_mode):
    """Preserve all coverage review reasons through cached decision replay."""
    pack, state = synthetic_workflow
    pack.sast.scan_error = True
    pack.network.enabled = False

    bundle = governance_node(state).update["governance_bundle"]

    scoring = bundle["scoring_v2"]
    assert scoring["overall_score"] == 65
    assert len(scoring["coverage_review_reasons"]) == 2
    assert all(
        reason in bundle["decision"]["final_reasons"]
        for reason in scoring["coverage_review_reasons"]
    )
    assert bundle["decision"]["final_verdict"] == "NEEDS_REVIEW"
    weighted = recompute_final_decision(bundle)
    # The weighted-score chain adds its own score line to the same reasons.
    assert weighted["final_reasons"][:2] == scoring["coverage_review_reasons"]
    if decision_mode:
        assert bundle["decision"]["final_reasons"] == scoring["coverage_review_reasons"]
    else:
        assert bundle["decision"]["final_reasons"] == weighted["final_reasons"]


def test_negative_file_count_keeps_the_recorded_coverage_reason(synthetic_workflow, decision_mode):
    """Regression: a pack with files_scanned = -1, no findings and network analysis.

    Both chains keep master's score, reason and verdict; the table's reasons are
    the engine's coverage reasons word for word.
    """
    pack, state = synthetic_workflow
    pack.sast.files_scanned = -1
    bundle = governance_node(state).update["governance_bundle"]

    reason = (
        "SAST coverage was not recorded for this scan; a rescan is needed to confirm "
        "every code unit was analyzed"
    )
    scoring = bundle["scoring_v2"]
    assert scoring["overall_score"] == 65
    assert scoring["coverage_review_reasons"] == [reason]
    assert scoring["decision"] == "NEEDS_REVIEW"
    decision = bundle["decision"]
    assert decision["final_verdict"] == "NEEDS_REVIEW"
    if decision_mode:
        assert decision["final_authority"] == "table_coverage"
        assert decision["final_reasons"] == [reason]
    else:
        assert decision["final_authority"] == "score_threshold"
        assert decision["final_reasons"] == [reason, "Overall score 65/100 below threshold"]
