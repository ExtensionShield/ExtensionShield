"""resolve() in baseline mode: an older report, no score and no confidence input."""

from types import SimpleNamespace

import pytest

import extension_shield.governance.decision_refresh as decision_refresh
from extension_shield.api.payload_helpers import refresh_governance_decision
from extension_shield.scoring.decision import RESCAN_NEEDED, resolve
from tests.api.test_public_decision_isolation import SCENARIOS

def _gates(*reasons):
    return [SimpleNamespace(reasons=[r]) for r in reasons]


@pytest.mark.parametrize(
    "inputs, authority, reasons",
    [
        (dict(blocking_gates=_gates("Saved gate reason")), "hard_gate", ["Saved gate reason"]),
        (dict(baseline_block_reasons=["Saved rule reason"]), "baseline_governance", ["Saved rule reason"]),
        (dict(blocking_gates=_gates("Gate"), baseline_block_reasons=["Rule"]), "baseline_governance", ["Rule"]),
    ],
)
def test_a_block_keeps_its_authority_and_reasons(inputs, authority, reasons):
    """The block authority and reasons the weighted chain gave, recorded from it
    before it was removed (phase 7.6)."""
    baseline = resolve(**inputs)
    assert baseline.verdict.value == "BLOCK"
    assert (baseline.authority, baseline.reasons) == (authority, reasons)


@pytest.mark.parametrize(
    "inputs",
    [
        {},
        dict(warning_gates=_gates("Saved warning")),
        dict(baseline_review_reasons=["Rule review"], extra_review_reasons=["Coverage gap"]),
    ],
)
def test_anything_else_needs_review_and_a_rescan_never_allow(inputs):
    decision = resolve(**inputs)
    assert decision.verdict.value == "NEEDS_REVIEW"
    assert decision.authority == "rescan_required"
    assert decision.reasons[0] == RESCAN_NEEDED
    for key in ("warning_gates", "baseline_review_reasons", "extra_review_reasons"):
        for item in inputs.get(key, []):
            text = item if isinstance(item, str) else item.reasons[0]
            assert text in decision.reasons


@pytest.mark.parametrize(
    "argument",
    [
        dict(overall_score=100),
        dict(security_score=100),
        dict(privacy_score=100),
        dict(governance_score=100),
        dict(overall_confidence=1.0),
        dict(insufficient_data=True),
    ],
)
def test_resolve_reads_no_score_or_confidence_input(argument):
    with pytest.raises(TypeError):
        resolve(**argument)


@pytest.mark.parametrize("scenario", sorted(SCENARIOS))
def test_the_older_report_path_passes_no_score_or_confidence(monkeypatch, scenario):
    calls = []
    real = decision_refresh.resolve_decision

    def spy(**kwargs):
        calls.append(kwargs)
        return real(**kwargs)

    monkeypatch.setattr(decision_refresh, "resolve_decision", spy)
    payload = SCENARIOS[scenario]()
    refresh_governance_decision(payload)
    assert calls
    for kwargs in calls:
        assert not {
            "overall_score", "security_score", "privacy_score", "governance_score",
            "overall_confidence",
        } & set(kwargs)
    decision = payload["governance_bundle"]["decision"]
    assert decision["final_verdict"] in ("BLOCK", "NEEDS_REVIEW")
    assert decision["final_authority"] in ("hard_gate", "baseline_governance", "rescan_required")
