"""Verify that coverage review reasons survive governance workflow and replay."""

import json
from pathlib import Path

import pytest

from extension_shield.scoring.decision import RESCAN_NEEDED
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


def test_missing_sast_reaches_the_final_workflow_verdict(synthetic_workflow):
    """Keep the missing-SAST review decision aligned with the shared example.

    The example was stored while the score decided, with the reason "SAST
    coverage missing; score capped at 80". No score exists since phase 7.6: a new
    scan words the same gap "SAST coverage missing; code was not analyzed", and
    the verdict and every other field stay as the example has them.
    """
    _, state = synthetic_workflow
    bundle = governance_node(state).update["governance_bundle"]

    scoring = bundle["scoring_v2"]
    assert "overall_score" not in scoring
    assert scoring["decision"] == "NEEDS_REVIEW"
    assert scoring["coverage_review_reasons"] == ["SAST coverage missing; code was not analyzed"]
    decision = bundle["decision"]
    example = json.loads(
        (Path(__file__).parents[1] / "fixtures/consumer_verdicts.json").read_text()
    )[0]
    assert example["id"] == "coverage_at_80"
    reworded = {"SAST coverage missing; score capped at 80": "SAST coverage missing; code was not analyzed"}
    expected_scoring = example["payload"]["scoring_v2"]
    assert scoring["coverage_review_reasons"] == [
        reworded.get(r, r) for r in expected_scoring["coverage_review_reasons"]
    ]
    expected_decision = example["payload"]["governance_bundle"]["decision"]
    # The shared example was decided by a score threshold; the table reaches the
    # same verdict and reasons from the coverage gap.
    authority = "table_coverage"
    assert {key: decision[key] for key in expected_decision} == {
        **expected_decision,
        "final_authority": authority,
        "final_reasons": [reworded.get(r, r) for r in expected_decision["final_reasons"]],
    }
    assert decision["final_verdict"] == "NEEDS_REVIEW"
    assert decision["final_reasons"] == scoring["coverage_review_reasons"]
    assert decision["decision_version"] == DECISION_VERSION
    # A replay without the table (resolve()'s baseline mode) reviews it too and
    # keeps the coverage reasons, after "Rescan needed".
    replayed = recompute_final_decision(bundle)
    assert (replayed["final_verdict"], replayed["final_authority"]) == (
        "NEEDS_REVIEW",
        "rescan_required",
    )
    assert replayed["final_reasons"][0] == RESCAN_NEEDED
    assert [r for r in replayed["final_reasons"] if r in decision["final_reasons"]] == (
        decision["final_reasons"]
    )


def test_fresh_workflow_publishes_baseline_without_using_policy_claims_in_state(
    synthetic_workflow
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
        "table_violation"
    )
    assert recompute_final_decision(bundle)["final_verdict"] == "BLOCK"


def test_multiple_coverage_reasons_survive_workflow_and_replay(synthetic_workflow):
    """Preserve all coverage review reasons through cached decision replay."""
    pack, state = synthetic_workflow
    pack.sast.scan_error = True
    pack.network.enabled = False

    bundle = governance_node(state).update["governance_bundle"]

    scoring = bundle["scoring_v2"]
    assert "overall_score" not in scoring
    assert len(scoring["coverage_review_reasons"]) == 2
    assert all(
        reason in bundle["decision"]["final_reasons"]
        for reason in scoring["coverage_review_reasons"]
    )
    assert bundle["decision"]["final_verdict"] == "NEEDS_REVIEW"
    replayed = recompute_final_decision(bundle)
    # A replay without the table keeps both, in order, after "Rescan needed".
    assert replayed["final_reasons"][0] == RESCAN_NEEDED
    assert [
        r for r in replayed["final_reasons"] if r in scoring["coverage_review_reasons"]
    ] == scoring["coverage_review_reasons"]
    assert bundle["decision"]["final_reasons"] == scoring["coverage_review_reasons"]


def test_negative_file_count_keeps_the_recorded_coverage_reason(synthetic_workflow):
    """Regression: a pack with files_scanned = -1, no findings and network analysis.

    The table keeps the recorded coverage reason, word for word, and the verdict.
    """
    pack, state = synthetic_workflow
    pack.sast.files_scanned = -1
    bundle = governance_node(state).update["governance_bundle"]

    reason = (
        "SAST coverage was not recorded for this scan; a rescan is needed to confirm "
        "every code unit was analyzed"
    )
    scoring = bundle["scoring_v2"]
    assert "overall_score" not in scoring
    assert scoring["coverage_review_reasons"] == [reason]
    assert scoring["decision"] == "NEEDS_REVIEW"
    decision = bundle["decision"]
    assert decision["final_verdict"] == "NEEDS_REVIEW"
    assert decision["final_authority"] == "table_coverage"
    assert decision["final_reasons"] == [reason]