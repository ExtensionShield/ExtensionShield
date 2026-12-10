"""Reports written while the table decided, read by the rollback build (ADR 0006 section 12).

A rollback flips ``TABLE_DECIDES`` back and bumps ``DECISION_VERSION`` (2.3.0 to
2.3.1). The database then holds reports the switched build wrote: decision
version 2.3.0, a ``table_*`` authority and a stored record marked authoritative.
Every read must re-derive them with the weighted-score chain, the same way on
every route, and exactly as if the rollback build had scanned them itself.
"""

import json
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from extension_shield.api import main
from extension_shield.api.database import Database
from extension_shield.api.scan_history import POINTER_ADVANCED, POINTER_BELOW_ALLOW_FLOOR
from extension_shield.governance.decision_refresh import DECISION_VERSION
from extension_shield.governance.signal_pack import CODE_INVENTORY_VERSION
from extension_shield.workflow.governance_nodes import governance_node
from tests.scoring.test_shadow_models import _pack
from tests.scoring.utils import make_test_manifest

EXT = "abcd" * 8
SWITCHED_DECISION_VERSION = "2.3.0"
FLAG = "extension_shield.scoring.decision.TABLE_DECIDES"
T0 = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)

# name -> (evidence, written by the switched build, served by the rollback build)
CASES = {
    "allow": (dict(), ("ALLOW", "table_pass"), ("ALLOW", "score_pass")),
    "review": (dict(coverage="partial"), ("NEEDS_REVIEW", "table_coverage"),
               ("NEEDS_REVIEW", "score_threshold")),
    "block": (dict(critical=True), ("BLOCK", "table_violation"), ("BLOCK", "hard_gate")),
    # The threshold-only case: the table allowed it, the weighted score reviews it.
    "threshold_only": (dict(warnings=5, last_updated="2023-01-01"), ("ALLOW", "table_pass"),
                       ("NEEDS_REVIEW", "score_threshold")),
}
ROUTES = ("results", "enforcement_bundle", "batch", "recent")


def _write(monkeypatch, pack, *, table_decides):
    """A stored report as the API keeps it, written with the given mode."""
    monkeypatch.setattr(FLAG, table_decides)
    monkeypatch.setattr(
        "extension_shield.workflow.governance_nodes.SignalPackBuilder.build",
        lambda *args, **kwargs: pack,
    )
    update = governance_node({"workflow_id": EXT, "manifest_data": make_test_manifest()}).update
    bundle = update["governance_bundle"]
    row = json.loads(
        json.dumps(
            {
                "extension_id": EXT,
                "extension_name": "Switched",
                "status": "completed",
                "timestamp": T0.isoformat(),
                "visibility": "public",
                "source": "webstore",
                "manifest": make_test_manifest(),
                "governance_bundle": bundle,
                "scoring_v2": bundle["scoring_v2"],
                "sast_results": {
                    "coverage": {"inventory_version": pack.sast.coverage_version}
                },
            },
            default=str,
        )
    )
    if table_decides:
        # The switched build stamps its own decision version on what it writes.
        row["governance_bundle"]["decision"]["decision_version"] = SWITCHED_DECISION_VERSION
    return row


def _read(route, row):
    """The decision one route serves for a stored report."""
    with patch.object(main, "db") as db, patch.dict(main.scan_results, {}, clear=True):
        db.get_scan_result.side_effect = lambda _: deepcopy(row)
        db.get_recent_scans.return_value = [deepcopy(row)]
        client = TestClient(main.app, raise_server_exceptions=False)
        if route == "batch":
            response = client.post("/api/scan/batch-results", json={"extension_ids": [EXT]})
        elif route == "recent":
            response = client.get("/api/recent?limit=1")
        else:
            response = client.get(f"/api/scan/{route}/{EXT}")
    assert response.status_code == 200
    body = response.json()
    if route == "batch":
        body = body[EXT]
    elif route == "recent":
        body = body["recent"][0]
    if route == "enforcement_bundle":
        return body["verdict"], body["bundle"]["decision"]
    decision = body["governance_bundle"]["decision"]
    assert body["final_verdict"] == decision["final_verdict"]
    assert body["final_authority"] == decision["final_authority"]
    return body["final_verdict"], decision


@pytest.mark.parametrize("case", list(CASES))
def test_a_switched_report_reads_as_the_rollback_build_decides(monkeypatch, case):
    evidence, written, served = CASES[case]
    row = _write(monkeypatch, _pack(**evidence), table_decides=True)
    stored = row["governance_bundle"]
    assert (stored["decision"]["final_verdict"], stored["decision"]["final_authority"]) == written
    assert stored["decision"]["decision_version"] == SWITCHED_DECISION_VERSION
    assert stored["decision_table"]["authoritative"] is True

    monkeypatch.setattr(FLAG, False)
    for route in ROUTES:
        verdict, decision = _read(route, row)
        assert (verdict, decision["final_authority"]) == served, route
        assert decision["decision_version"] == DECISION_VERSION, route
        for field in ("deciding_row", "policy_version", "assessments"):
            assert field not in decision, (route, field)
        assert not decision["final_authority"].startswith("table_"), route


@pytest.mark.parametrize("case", list(CASES))
def test_list_and_detail_agree_with_what_the_rollback_build_writes(monkeypatch, case):
    """A switched report serves exactly what a report the rollback build wrote serves."""
    evidence = CASES[case][0]
    switched = _write(monkeypatch, _pack(**evidence), table_decides=True)
    rolled_back = _write(monkeypatch, _pack(**evidence), table_decides=False)
    monkeypatch.setattr(FLAG, False)
    keys = ("final_verdict", "final_authority", "final_reasons", "decision_version")
    for route in ROUTES:
        _, served = _read(route, switched)
        _, own = _read(route, rolled_back)
        assert {k: served[k] for k in keys} == {k: own[k] for k in keys}, route


def test_a_rollback_allow_below_the_floor_is_not_current_and_not_served(tmp_path, monkeypatch):
    """A newer build raised the coverage floor. A rollback build that stamps the older
    coverage version and says ALLOW does not move the pointer, and a read re-derives
    its stored evidence to a review, not an ALLOW."""
    db = Database(str(tmp_path / "t.db"))
    history = db.scan_history
    switched = _write(monkeypatch, _pack(), table_decides=True)
    assert db.record_scan(switched, scan_id="switched", started_at=T0)["pointer"] == (
        POINTER_ADVANCED
    )
    history.raise_allow_floor(SWITCHED_DECISION_VERSION, CODE_INVENTORY_VERSION)

    older = _pack()
    older.sast.coverage_version = CODE_INVENTORY_VERSION - 1
    rolled_back = _write(monkeypatch, older, table_decides=False)
    # The rollback build's own verdict for this evidence is not an ALLOW either;
    # force the stored claim to ALLOW to test both guards on their own.
    rolled_back["governance_bundle"]["decision"].update(
        final_verdict="ALLOW", final_authority="score_pass", decision_version=DECISION_VERSION
    )
    rolled_back["scoring_v2"]["decision"] = "ALLOW"

    outcome = db.record_scan(rolled_back, scan_id="rollback", started_at=T0 + timedelta(days=1))
    assert outcome["pointer"] == POINTER_BELOW_ALLOW_FLOOR
    assert history.get_current_report(f"cws:{EXT}")["scan_id"] == "switched"

    for route in ROUTES:
        verdict, decision = _read(route, rolled_back)
        assert verdict == "NEEDS_REVIEW", route
        assert any("older code inventory" in reason for reason in decision["final_reasons"])
