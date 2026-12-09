"""ADR 0006 §8 and §10 (context-blind): the decision table takes no number and
no reputation, maintenance or store-statistics input. Changing any of them
leaves its verdict, its deciding row and every concern or violation unchanged.
A reputation signal may appear only as a note, for a reviewer to read."""

import copy

import pytest

from extension_shield.scoring.engine import ScoringEngine
from extension_shield.workflow.governance_nodes import governance_node

BASE = {
    "workflow_id": "context_blind",
    "chrome_extension_path": "https://chromewebstore.google.com/detail/t/abcdefghijklmnopqrstuvwxyzabcdef",
    "manifest_data": {
        "name": "Context test",
        "version": "1.0.0",
        "manifest_version": 3,
        "permissions": ["storage"],
        "background": {"service_worker": "background.js"},
    },
    "analysis_results": {
        "permissions_analysis": {"permissions": ["storage"], "permissions_details": {}},
        "javascript_analysis": {"sast_findings": {}, "total_findings": 0},
        "entropy_analysis": {"high_entropy_files": [], "obfuscated_files": []},
    },
    "extension_metadata": {
        "title": "Context test",
        "description": "Stores a note",
        "privacy_policy_url": "https://example.test/privacy",
    },
    "extracted_files": ["manifest.json", "background.js"],
    "extension_dir": "/tmp/context_blind",
}

LOW_REPUTATION = {"user_count": 12, "rating": 1.0, "ratings_count": 3, "last_updated": "2015-01-01"}
HIGH_REPUTATION = {"user_count": 9_000_000, "rating": 4.9, "ratings_count": 90_000, "last_updated": "2026-12-01"}


def _chromestats(level, points):
    return {
        "enabled": True,
        "total_risk_score": points,
        "overall_risk_level": level,
        "risk_indicators": ["indicator"] if points else [],
        "version_match": True,
        "provider_version": "1.0.0",
        "scanned_version": "1.0.0",
    }


def _with(metadata=None, chromestats=None):
    state = copy.deepcopy(BASE)
    state["extension_metadata"].update(metadata or {})
    if chromestats is not None:
        state["analysis_results"]["chromestats_analysis"] = chromestats
    return state


def _table(state, monkeypatch=None, score=None):
    if score is not None:
        real = ScoringEngine.calculate_scores

        def fixed(self, *args, **kwargs):
            result = real(self, *args, **kwargs)
            for field in ("overall_score", "security_score", "privacy_score", "governance_score"):
                setattr(result, field, score)
            return result

        monkeypatch.setattr(ScoringEngine, "calculate_scores", fixed)
    record = governance_node(state).update["governance_bundle"]["decision_table"]
    claims = sorted(
        claim.split("#")[0]
        for assessment in record["assessments"]
        if assessment["level"] != "note"
        for claim in assessment["deciding"]
    )
    return record["verdict"], record["deciding_row"], claims


def _notes(state):
    record = governance_node(state).update["governance_bundle"]["decision_table"]
    return sorted(
        claim.split("#")[0]
        for assessment in record["assessments"]
        if assessment["level"] == "note"
        for claim in assessment["deciding"]
    )


@pytest.mark.parametrize(
    "variant",
    [
        pytest.param({"metadata": LOW_REPUTATION}, id="low-reputation"),
        pytest.param({"metadata": HIGH_REPUTATION}, id="high-reputation"),
        pytest.param({"chromestats": _chromestats("low", 0)}, id="chromestats-low"),
        pytest.param({"chromestats": _chromestats("high", 70)}, id="chromestats-high"),
        pytest.param({"chromestats": _chromestats("critical", 95)}, id="chromestats-critical"),
        pytest.param(
            {"metadata": LOW_REPUTATION, "chromestats": _chromestats("critical", 95)},
            id="low-reputation-and-critical",
        ),
    ],
)
def test_reputation_and_store_statistics_never_change_the_table(variant):
    assert _table(_with(**variant)) == _table(_with())


@pytest.mark.parametrize("score", [0, 100])
def test_the_number_never_changes_the_table(monkeypatch, score):
    baseline = _table(_with())
    assert _table(_with(), monkeypatch, score) == baseline


def test_a_chromestats_rating_is_only_a_note():
    notes = _notes(_with(chromestats=_chromestats("critical", 95)))
    assert "rulepack.advisory:ENTERPRISE_GOV_BASELINE::R11" in notes
    assert notes != _notes(_with())
