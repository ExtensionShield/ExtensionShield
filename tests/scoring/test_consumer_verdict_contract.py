"""Verify the backend decision contract against the client fixture set."""

import json
from pathlib import Path

import pytest

from extension_shield.scoring.engine import _weighted_decision
from extension_shield.utils.verdict_risk import resolve_authoritative_decision

FIXTURES = json.loads((Path(__file__).parents[1] / "fixtures/consumer_verdicts.json").read_text())


@pytest.mark.parametrize("case", FIXTURES, ids=lambda case: case["id"])
def test_shared_public_decision(case):
    """Preserve same-record verdict, authority and reasons, including abstention."""
    expected = case["expected"]
    decision = resolve_authoritative_decision(case["payload"])
    if expected["verdict"] is None:
        assert decision is None
    else:
        assert decision is not None
        assert (decision.verdict, decision.authority, list(decision.reasons)) == (
            expected["verdict"],
            expected["authority"],
            expected["reasons"],
        )


@pytest.mark.parametrize(
    "case", [case for case in FIXTURES if case.get("threshold")], ids=lambda case: case["id"]
)
def test_shared_examples_use_actual_backend_thresholds(case):
    """Run the engine's deprecated weighted decision at exact boundaries with all
    other evidence held fixed. Stored reports carry these authorities; clients
    still read them."""
    expected = case["expected"]
    decision = _weighted_decision(overall_score=expected["score"], security_score=95, overall_confidence=0.9)
    assert (decision.verdict.value, decision.authority, decision.reasons) == (
        expected["verdict"],
        expected["authority"],
        expected["reasons"],
    )
