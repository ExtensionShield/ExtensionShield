"""Verify the backend decision contract against the client fixture set."""

import json
from pathlib import Path

import pytest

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
