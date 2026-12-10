"""Stored reports are decided by the table without the numeric replay (plan §4.8 row 3)."""

from copy import deepcopy

import pytest

from extension_shield.api import commercial_replay
from extension_shield.api.payload_helpers import refresh_governance_decision
from extension_shield.governance.decision_refresh import DECISION_VERSION
from tests.api.test_decision_table_fields import VERDICT_FIELDS, _row
from tests.scoring.test_evidence_bundles import BLOCK_STATE, REVIEW_STATE

pytestmark = pytest.mark.usefixtures("decision_mode")
STATES = pytest.mark.parametrize("state", [REVIEW_STATE, BLOCK_STATE], ids=["review", "block"])


def _served(payload, detail=True):
    payload = deepcopy(payload)
    refresh_governance_decision(payload, detail=detail)
    return payload


def _engine_breaks(monkeypatch):
    def boom(*_, **__):
        raise ValueError("engine broke")

    monkeypatch.setattr(commercial_replay.ScoringEngine, "calculate_scores", boom)


@STATES
def test_the_table_verdict_does_not_need_the_engine(monkeypatch, decision_mode, state):
    row = _row(state)
    expected = _served(row)
    _engine_breaks(monkeypatch)
    served = _served(row)
    decision = served["governance_bundle"]["decision"]
    if decision_mode:
        assert {k: served[k] for k in VERDICT_FIELDS} == {k: expected[k] for k in VERDICT_FIELDS}
        assert decision["decision_version"] == DECISION_VERSION
        assert "replay_status" not in decision
        assert decision["deciding_row"] == expected["governance_bundle"]["decision"]["deciding_row"]
        assert served["decision_table"]["verdict"] == expected["decision_table"]["verdict"]
        assert served["governance_bundle"]["scoring_v2"].get("overall_score") is None
    else:
        # Rollback: the weighted chain needs the engine, so the scan goes to review.
        assert decision["replay_status"] == "incomplete"
        assert decision["final_verdict"] != "ALLOW"


@STATES
def test_a_rule_that_could_not_be_replayed_sends_the_scan_to_review(monkeypatch, decision_mode, state):
    row = _row(state)
    expected = _served(row)
    monkeypatch.setattr(commercial_replay, "_validated_rules", lambda *_: ([], [], False))
    monkeypatch.setattr(
        "extension_shield.governance.decision_refresh._validated_rules", lambda *_: ([], [], False)
    )
    decision = _served(row)["governance_bundle"]["decision"]
    assert decision["replay_status"] == "incomplete"
    assert decision["final_verdict"] != "ALLOW"
    if expected["final_verdict"] == "BLOCK":
        assert decision["final_verdict"] == "BLOCK"


@STATES
def test_list_and_detail_reads_agree(decision_mode, state):
    row = _row(state)
    listed, detailed = _served(row, detail=False), _served(row)
    assert {k: listed[k] for k in VERDICT_FIELDS} == {k: detailed[k] for k in VERDICT_FIELDS}
    if decision_mode:
        assert listed["assessments"] == [
            {key: a[key] for key in ("dimension", "level", "coverage")}
            for a in detailed["decision_table"]["assessments"]
        ]
