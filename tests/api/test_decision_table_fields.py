"""Phase 4: the decision table's record is stored with a scan and served on detail reads only."""

import json
from copy import deepcopy
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from extension_shield.api import commercial_replay, main
from extension_shield.api.payload_helpers import refresh_governance_decision
from extension_shield.api.scan_history import SqliteScanHistory
from extension_shield.scoring import decision_table
from extension_shield.workflow.governance_nodes import governance_node
from tests.scoring.test_evidence_bundles import BLOCK_STATE, REVIEW_STATE

EXTENSION_ID = REVIEW_STATE["workflow_id"]
RECORD_KEYS = {
    "authoritative",
    "verdict",
    "authority",
    "reasons",
    "deciding_row",
    "policy_version",
    "assessments",
    "findings",
}
VERDICT_FIELDS = ("final_verdict", "final_authority", "final_reasons", "governance_verdict")
TABLE_FIELDS = ("deciding_row", "policy_version", "assessments")

# Every test here runs with the table deciding and on the rollback path.
pytestmark = pytest.mark.usefixtures("decision_mode")


def _row(state=REVIEW_STATE):
    """A stored scan as the API keeps it: JSON, with the bundle the workflow wrote."""
    bundle = governance_node(state).update["governance_bundle"]
    return json.loads(
        json.dumps(
            {
                "extension_id": state["workflow_id"],
                "extension_name": "Bundle Test",
                "status": "completed",
                "visibility": "public",
                "source": "webstore",
                "manifest": state["manifest_data"],
                "governance_bundle": bundle,
                "scoring_v2": bundle["scoring_v2"],
            },
            default=str,
        )
    )


def _request(route, row, cached=None):
    with (
        patch.object(main, "db") as db,
        patch.dict(main.scan_results, cached or {}, clear=True),
        patch.object(main, "_get_current_user_id", return_value="test-history-user"),
        patch("extension_shield.utils.mode.get_feature_flags") as flags,
    ):
        flags.return_value.history_enabled = True
        db.get_scan_result.side_effect = lambda _: deepcopy(row)
        db.get_recent_scans.return_value = [deepcopy(row)]
        db.get_user_scan_history.side_effect = lambda **_: [deepcopy(row)]
        client = TestClient(main.app, raise_server_exceptions=False)
        if route in ("history", "history/private"):
            response = client.get(f"/api/{route}", headers={"Authorization": "Bearer synthetic"})
        elif route == "batch":
            response = client.post(
                "/api/scan/batch-results", json={"extension_ids": [EXTENSION_ID]}
            )
        elif route == "recent":
            response = client.get("/api/recent?limit=1")
        else:
            response = client.get(f"/api/scan/{route}/{EXTENSION_ID}")
        cache = dict(main.scan_results)
    assert response.status_code == 200
    return response, cache


# --- stored ----------------------------------------------------------------------


@pytest.mark.parametrize("state", [REVIEW_STATE, BLOCK_STATE], ids=["review", "block"])
def test_a_scan_stores_the_table_record_in_its_bundle(state, decision_mode):
    update = governance_node(state).update
    stored = update["governance_bundle"]["decision_table"]
    assert set(stored) == RECORD_KEYS
    assert stored["authoritative"] is decision_mode
    decision = update["governance_bundle"]["decision"]
    # These fixtures are decided the same way by both chains.
    assert decision["final_verdict"] == stored["verdict"] == update["governance_verdict"]
    for field in TABLE_FIELDS:
        if decision_mode:
            assert decision[field] == stored[field]
        else:
            assert field not in decision
    assert stored["policy_version"] == decision_table.POLICY_VERSION
    assert stored["deciding_row"] in ("R3", "R4", "R5", "R6")
    assert [a["dimension"] for a in stored["assessments"]] == list(decision_table.DIMENSIONS)
    assert stored["findings"] and all(f["observations"] >= 1 for f in stored["findings"])


def test_a_failing_table_fails_the_scan_or_leaves_the_rollback_decision(
    monkeypatch, decision_mode
):
    """While the table decides a scan without it fails (the existing ERROR path).
    On rollback the stored decision is the weighted one, with or without the table."""
    with_table = governance_node(REVIEW_STATE).update
    assert with_table["governance_bundle"]["decision_table"]["authoritative"] is decision_mode

    def boom(**_):
        raise RuntimeError("table broke")

    monkeypatch.setattr(decision_table, "evaluate", boom)
    without = governance_node(REVIEW_STATE).update
    if decision_mode:
        assert without["governance_verdict"] == "ERROR"
        assert without["governance_bundle"] is None
        return
    assert "decision_table" not in without["governance_bundle"]
    assert without["governance_verdict"] == with_table["governance_verdict"]
    assert without["governance_bundle"]["decision"] == with_table["governance_bundle"]["decision"]
    for field in ("overall_score", "security_score", "privacy_score", "governance_score"):
        assert (
            without["governance_bundle"]["scoring_v2"][field]
            == with_table["governance_bundle"]["scoring_v2"][field]
        )
    assert set(without["governance_bundle"]) | {"decision_table"} == set(
        with_table["governance_bundle"]
    )


def test_scan_history_keeps_the_record(tmp_path):
    history = SqliteScanHistory(str(tmp_path / "history.db"))
    history.init_schema()
    row = _row()
    history.record_scan(row, scan_id="scan-1", started_at="2026-12-08T00:00:00Z")
    current = history.get_current_report(f"cws:{EXTENSION_ID}", with_result=True)
    kept = current["result"]["governance_bundle"]["decision_table"]
    assert kept == row["governance_bundle"]["decision_table"]
    # The verdict columns still describe the live decision.
    assert current["verdict"] == row["governance_bundle"]["decision"]["final_verdict"]


# --- replayed and served ----------------------------------------------------------


@pytest.mark.parametrize("state", [REVIEW_STATE, BLOCK_STATE], ids=["review", "block"])
def test_a_detail_read_replays_the_record_the_scan_stored(state):
    payload = _row(state)
    stored = payload["governance_bundle"]["decision_table"]
    refresh_governance_decision(payload, detail=True)
    assert payload["decision_table"] == stored
    # Served once, beside the bundle: the served bundle holds evidence and the verdict.
    assert "decision_table" not in payload["governance_bundle"]
    assert "decision_table" not in payload["summary"]["governance_bundle"]
    assert payload["governance_bundle"]["decision"].get("replay_status") is None


def test_the_served_record_is_derived_not_copied():
    payload = _row()
    honest = deepcopy(payload["governance_bundle"]["decision_table"])
    payload["governance_bundle"]["decision_table"]["verdict"] = "ALLOW"
    payload["governance_bundle"]["decision_table"]["findings"] = []
    refresh_governance_decision(payload, detail=True)
    assert payload["decision_table"] == honest


def test_asking_for_the_record_changes_no_verdict_field():
    listed = _row(BLOCK_STATE)
    detailed = deepcopy(listed)
    refresh_governance_decision(listed)
    refresh_governance_decision(detailed, detail=True)
    assert "decision_table" not in json.dumps(listed)
    detailed.pop("decision_table")
    assert detailed == listed


def test_a_list_read_removes_a_record_left_by_a_detail_read():
    payload = _row()
    refresh_governance_decision(payload, detail=True)
    assert "decision_table" in payload
    refresh_governance_decision(payload)
    assert "decision_table" not in json.dumps(payload)


def test_a_scan_that_does_not_replay_serves_no_record():
    payload = _row()
    payload["governance_bundle"]["signal_pack"]["unexpected"] = 1
    refresh_governance_decision(payload, detail=True)
    assert "decision_table" not in json.dumps(payload)
    assert payload["governance_bundle"]["decision"]["replay_status"] == "incomplete"


def test_a_payload_without_saved_analysis_keeps_no_record():
    for detail in (False, True):
        payload = {
            "extension_id": EXTENSION_ID,
            "status": "running",
            "decision_table": {"authoritative": True},
        }
        refresh_governance_decision(payload, detail=detail)
        assert "decision_table" not in payload


@pytest.mark.parametrize("state", [REVIEW_STATE, BLOCK_STATE], ids=["review", "block"])
def test_a_failing_table_replay_fails_safely(monkeypatch, decision_mode, state):
    """While the table decides there is no verdict without it: the stored scan goes
    to review, never ALLOW, and an established block stays a block. On rollback
    the weighted score still decides, so the verdict is unchanged."""
    row = _row(state)  # stored before the table breaks
    expected = deepcopy(row)
    refresh_governance_decision(expected)

    def boom(**_):
        raise RuntimeError("table broke")

    monkeypatch.setattr(commercial_replay.decision_table, "evaluate", boom)
    payload = deepcopy(row)
    refresh_governance_decision(payload, detail=True)
    assert "decision_table" not in payload
    decision = payload["governance_bundle"]["decision"]
    if decision_mode:
        assert decision["final_verdict"] != "ALLOW"
        assert decision["replay_status"] == "incomplete"
        if expected["final_verdict"] == "BLOCK":
            assert decision["final_verdict"] == "BLOCK"
    else:
        assert {k: payload[k] for k in VERDICT_FIELDS} == {k: expected[k] for k in VERDICT_FIELDS}


# --- endpoints --------------------------------------------------------------------


@pytest.mark.parametrize("route", ["results", "enforcement_bundle"])
def test_detail_endpoints_return_the_record(route):
    row = _row()
    response, _ = _request(route, row)
    served = response.json()["decision_table"]
    assert served == row["governance_bundle"]["decision_table"]
    assert set(served) == RECORD_KEYS
    assert response.text.count('"decision_table"') == 1


@pytest.mark.parametrize("route", ["batch", "recent"])
def test_list_endpoints_never_return_the_record(route):
    response, _ = _request(route, _row())
    assert "decision_table" not in response.text
    assert '"findings"' not in response.text or '"deciding_row"' not in response.text


def test_a_list_read_after_a_detail_read_returns_no_record():
    row = _row()
    _, cache = _request("results", row)
    assert "decision_table" in cache[EXTENSION_ID]
    response, _ = _request("batch", row, cached=cache)
    assert "decision_table" not in response.text
    assert '"findings"' not in response.text


def test_the_detail_response_keeps_every_field_it_had():
    row = _row()
    before = deepcopy(row)
    refresh_governance_decision(before)
    response, _ = _request("results", row)
    served = response.json()
    assert set(before) <= set(served)
    assert {k: served[k] for k in VERDICT_FIELDS} == {k: before[k] for k in VERDICT_FIELDS}
    assert served["governance_bundle"]["decision"] == before["governance_bundle"]["decision"]
    assert served["scoring_v2"] == json.loads(json.dumps(before["scoring_v2"]))


# --- assessments on every row ----------------------------------------------------

LIST_ROUTES = ["recent", "history", "history/private", "batch"]


@pytest.fixture(autouse=True)
def _fresh_rate_limits():
    """These tests call the batch endpoint often; leave its limit as they found it."""
    if main.limiter is not None:
        main.limiter.reset()
    yield
    if main.limiter is not None:
        main.limiter.reset()


def _served_rows(route, response):
    body = response.json()
    if route == "recent":
        return body["recent"]
    if route == "batch":
        return [body[EXTENSION_ID]]
    return body["history"]


def _slim(record):
    return [
        {"dimension": a["dimension"], "level": a["level"], "coverage": a["coverage"]}
        for a in record["assessments"]
    ]


@pytest.mark.parametrize("route", LIST_ROUTES)
@pytest.mark.parametrize("state", [REVIEW_STATE, BLOCK_STATE], ids=["review", "block"])
def test_list_rows_carry_the_assessments_behind_the_served_verdict(route, state, decision_mode):
    row = _row(state)
    stored = row["governance_bundle"]["decision_table"]
    response, _ = _request(route, row)
    (served,) = _served_rows(route, response)
    if decision_mode:
        # The table decided this verdict: its level and coverage, and nothing else.
        assert served["final_verdict"] == stored["verdict"]
        assert served["assessments"] == _slim(stored)
        assert {d["dimension"] for d in served["assessments"]} == {"security", "privacy", "governance"}
    else:
        # On rollback the weighted chain decides; there are no assessments for its verdict.
        assert "assessments" not in served
    assert "decision_table" not in response.text
    assert '"examples"' not in response.text


@pytest.mark.parametrize("route", LIST_ROUTES)
def test_a_row_that_does_not_replay_gets_no_assessments(route):
    row = _row()
    row["governance_bundle"]["signal_pack"]["unexpected"] = 1
    response, _ = _request(route, row)
    (served,) = _served_rows(route, response)
    assert served["governance_bundle"]["decision"]["replay_status"] == "incomplete"
    assert "assessments" not in served


def test_assessments_change_no_verdict_field_and_follow_the_detail_record():
    listed = _row(BLOCK_STATE)
    detailed = deepcopy(listed)
    refresh_governance_decision(listed)
    refresh_governance_decision(detailed, detail=True)
    assert listed.get("assessments") == (
        _slim(detailed["decision_table"]) if detailed["decision_table"]["authoritative"] else None
    )
    detailed.pop("decision_table")
    assert detailed == listed


def test_a_list_read_drops_assessments_it_cannot_vouch_for():
    payload = _row()
    refresh_governance_decision(payload)
    payload["governance_bundle"]["signal_pack"]["unexpected"] = 1
    payload["summary"]["governance_bundle"]["signal_pack"]["unexpected"] = 1
    refresh_governance_decision(payload)
    assert "assessments" not in payload
    for detail in (False, True):
        running = {"extension_id": EXTENSION_ID, "status": "running", "assessments": [{"level": "none"}]}
        refresh_governance_decision(running, detail=detail)
        assert "assessments" not in running


def test_recent_response_size_before_and_after(decision_mode):
    """The assessments add a small, fixed amount per row, and only when the table decided."""
    from extension_shield.api import payload_helpers

    row = _row()
    with_rows, _ = _request("recent", row)
    with patch.object(payload_helpers, "served_assessments", return_value=None):
        without_rows, _ = _request("recent", row)
    assert "assessments" not in without_rows.json()["recent"][0]
    added = len(with_rows.content) - len(without_rows.content)
    if decision_mode:
        assert 0 < added <= 300, added
    else:
        assert added == 0
