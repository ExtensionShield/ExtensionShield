"""Stored reports are decided by the table without the numeric replay (plan §4.8 row 3)."""

from copy import deepcopy

import pytest

from extension_shield.api import commercial_replay
from extension_shield.api.payload_helpers import needs_rescan, refresh_governance_decision
from extension_shield.governance.decision_refresh import DECISION_VERSION
from tests.api.test_decision_table_fields import TABLE_FIELDS, VERDICT_FIELDS, _row
from tests.scoring.test_evidence_bundles import BLOCK_STATE, REVIEW_STATE

STATES = pytest.mark.parametrize("state", [REVIEW_STATE, BLOCK_STATE], ids=["review", "block"])


def _served(payload, detail=True):
    payload = deepcopy(payload)
    refresh_governance_decision(payload, detail=detail)
    return payload


@STATES
def test_the_table_verdict_needs_no_engine(state):
    """The engine was removed in phase 7.6; the stored report is still decided."""
    assert not hasattr(commercial_replay, "ScoringEngine")
    with pytest.raises(ModuleNotFoundError):
        __import__("extension_shield.scoring.engine")
    served = _served(_row(state))
    decision = served["governance_bundle"]["decision"]
    assert decision["decision_version"] == DECISION_VERSION
    assert "replay_status" not in decision
    assert decision["deciding_row"]
    assert served["decision_table"]["verdict"] == served["final_verdict"]
    assert "overall_score" not in served["governance_bundle"]["scoring_v2"]


@STATES
def test_a_rule_that_could_not_be_replayed_sends_the_scan_to_review(monkeypatch, state):
    row = _row(state)
    expected = _served(row)
    monkeypatch.setattr(commercial_replay, "_validated_rules", lambda *_: ([], [], False))
    monkeypatch.setattr(
        "extension_shield.governance.decision_refresh._validated_rules", lambda *_: ([], [], False)
    )
    served = _served(row)
    decision = served["governance_bundle"]["decision"]
    assert decision["replay_status"] == "incomplete"
    # Never an allow: a block only from validated saved block gates, else review;
    # served, and marked for a rescan.
    assert decision["final_verdict"] in ("BLOCK", "NEEDS_REVIEW")
    assert not needs_rescan(served) and served["rescan_needed"] is True
    assert expected["final_verdict"] != "ALLOW"


@STATES
def test_a_report_saved_without_the_record_of_the_privacy_section_is_decided_the_same(state):
    row = _row(state)
    older = deepcopy(row)
    assert older["governance_bundle"]["store_listing"].pop("privacy_section")["state"] == "empty"
    served, before = _served(row), _served(older)

    assert {k: served[k] for k in VERDICT_FIELDS} == {k: before[k] for k in VERDICT_FIELDS}
    decisions = [report["governance_bundle"]["decision"] for report in (served, before)]
    assert {k: decisions[0][k] for k in TABLE_FIELDS} == {k: decisions[1][k] for k in TABLE_FIELDS}
    assert "replay_status" not in decisions[1] and not before.get("rescan_needed")


@STATES
def test_list_and_detail_reads_agree(state):
    row = _row(state)
    listed, detailed = _served(row, detail=False), _served(row)
    assert {k: listed[k] for k in VERDICT_FIELDS} == {k: detailed[k] for k in VERDICT_FIELDS}
    assert listed["assessments"] == [
        {key: a[key] for key in ("dimension", "level", "coverage")}
        for a in detailed["decision_table"]["assessments"]
    ]
