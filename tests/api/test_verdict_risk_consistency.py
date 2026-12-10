from copy import deepcopy
from typing import Any, Dict
from unittest.mock import MagicMock, patch

import pytest

from fastapi.testclient import TestClient

from extension_shield.api.main import app, scan_results


def _row(ext_id: str, verdict: str, risk_level: str = "low", score: int = 86) -> Dict[str, Any]:
    return {
        "extension_id": ext_id,
        "extension_name": "Verdict Fixture",
        "url": f"https://chromewebstore.google.com/detail/verdict-fixture/{ext_id}",
        "timestamp": "2026-07-08T12:00:00+00:00",
        "status": "completed",
        "security_score": score,
        "risk_level": risk_level,
        "total_findings": 1,
        "high_risk_count": 0,
        "medium_risk_count": 1,
        "low_risk_count": 0,
        "metadata": {},
        "manifest": {
            "name": "Verdict Fixture",
            "version": "1.0.0",
            "manifest_version": 3,
            "permissions": [],
            "host_permissions": [],
        },
        "permissions_analysis": {},
        "sast_results": {},
        "webstore_analysis": {},
        "summary": {},
        "impact_analysis": {},
        "privacy_compliance": {},
        "extracted_path": None,
        "extracted_files": [],
        "scoring_v2": {
            "scoring_version": "2.1.0",
            "overall_score": score,
            "risk_level": risk_level,
            "decision": "ALLOW",
        },
        "governance_bundle": {
            "decision": {
                "final_verdict": verdict,
                "final_authority": "test",
                "final_reasons": ["fixture"],
            }
        },
        "governance_verdict": verdict,
        "final_verdict": verdict,
    }


def _stored(monkeypatch, ext_id, **evidence):
    """A report as a scan writes it, with the signal pack the decision table replays."""
    from tests.api.stored_scan import stored_scan
    from tests.scoring.test_shadow_models import _pack

    row = stored_scan(monkeypatch, _pack(**evidence), extension_id=ext_id)
    row["url"] = f"https://chromewebstore.google.com/detail/verdict-fixture/{ext_id}"
    return row


@pytest.mark.parametrize(
    "evidence,verdict,risk",
    [({"critical": True}, "BLOCK", "high"), ({"coverage": "partial"}, "NEEDS_REVIEW", "medium")],
    ids=["block", "review"],
)
def test_result_and_recent_risk_labels_follow_the_verdict(monkeypatch, evidence, verdict, risk):
    client = TestClient(app)
    ext_id = "abcdefghijklmnopabcdefghijklmnop"
    scan_results.pop(ext_id, None)
    row = _stored(monkeypatch, ext_id, **evidence)
    # A stale top-level label must not leak through.
    row.update(risk_level="low", security_score=94)

    with patch("extension_shield.api.main.db") as mock_db:
        mock_db.get_scan_result.side_effect = lambda _: deepcopy(row)
        mock_db.get_recent_scans.return_value = [deepcopy(row)]

        result_response = client.get(f"/api/scan/results/{ext_id}")
        recent_response = client.get("/api/recent?limit=1")
    scan_results.pop(ext_id, None)

    assert result_response.status_code == recent_response.status_code == 200
    (listed,) = recent_response.json()["recent"]
    assert result_response.json()["final_verdict"] == listed["final_verdict"] == verdict
    assert result_response.json()["overall_risk"] == listed["risk_level"] == risk


def test_conflicting_aliases_are_reconciled_with_nested_authority_on_detail_and_recent(monkeypatch):
    ext_id = "cdefghijklmnopabcdefghijklmnopac"
    row = _stored(monkeypatch, ext_id, critical=True)
    row.update(
        final_verdict="ALLOW",
        governance_verdict="NEEDS_REVIEW",
        decision_authority="score_pass",
        final_reasons=["stale alias"],
    )
    row["report_view_model"] = {"consumer_insights": {}}
    scan_results.pop(ext_id, None)

    with patch("extension_shield.api.main.db") as mock_db:
        mock_db.get_scan_result.side_effect = lambda _: deepcopy(row)
        mock_db.get_recent_scans.return_value = [deepcopy(row)]
        with TestClient(app) as client:
            detail = client.get(f"/api/scan/results/{ext_id}")
            from_memory = client.get(f"/api/scan/results/{ext_id}")
            recent = client.get("/api/recent?limit=1")
    scan_results.pop(ext_id, None)

    assert (detail.status_code, from_memory.status_code, recent.status_code) == (200, 200, 200)
    detail_row = detail.json()
    recent_row = recent.json()["recent"][0]
    for result in (detail_row, from_memory.json(), recent_row):
        assert result["final_verdict"] == result["governance_verdict"] == "BLOCK"
        assert result["final_authority"] == result["decision_authority"] == "table_violation"
        assert "stale alias" not in result["final_reasons"]
        assert result["scoring_v2"]["decision"] == "BLOCK"
    assert detail_row["overall_risk"] == recent_row["risk_level"] == "high"


@pytest.mark.parametrize("verdict", ["ALLOW", "NEEDS_REVIEW", "BLOCK"])
def test_a_report_saved_without_its_pack_is_never_served_as_low_risk(verdict):
    """Detail, recent, batch and enforcement serve a block or review, never an allow."""
    ext_id = "defghijklmnopabcdefghijklmnopabc"
    row = _row(ext_id, verdict, "low", 92)
    scan_results.pop(ext_id, None)
    client = TestClient(app)
    with patch("extension_shield.api.main.db") as mock_db:
        mock_db.get_scan_result.side_effect = lambda _: deepcopy(row)
        mock_db.get_recent_scans.return_value = [deepcopy(row)]
        detail = client.get(f"/api/scan/results/{ext_id}")
        recent = client.get("/api/recent?limit=1")
        batch = client.post("/api/scan/batch-results", json={"extension_ids": [ext_id]})
        enforcement = client.get(f"/api/scan/enforcement_bundle/{ext_id}")
        mock_db.update_scan_summary.assert_not_called()
    scan_results.pop(ext_id, None)

    assert detail.status_code == enforcement.status_code == 200
    served = detail.json()["final_verdict"]
    assert served in ("BLOCK", "NEEDS_REVIEW")
    assert enforcement.json()["verdict"] == served
    assert detail.json()["overall_risk"] != "low"
    (listed,) = recent.json()["recent"]
    assert listed["final_verdict"] == served and listed["risk_level"] != "low"
    assert batch.json()[ext_id]["final_verdict"] == served


def test_recent_backfill_uses_the_nested_verdict_already_loaded_with_missing_layers(monkeypatch):
    ext_id = "efghijklmnopabcdefghijklmnopabcd"
    full = _stored(monkeypatch, ext_id, critical=True)
    thin = _row(ext_id, "ALLOW")
    thin.pop("governance_bundle")

    with patch("extension_shield.api.main.db") as mock_db:
        mock_db.get_scan_result.return_value = full
        mock_db.get_recent_scans.return_value = [thin]
        response = TestClient(app).get("/api/recent?limit=1")

    assert response.status_code == 200
    recent = response.json()["recent"][0]
    assert recent["final_verdict"] == "BLOCK"
    assert recent["final_authority"] == "table_violation"
    assert recent["risk_level"] == "high"


def test_risk_projection_preserves_zero_for_overall_and_layers():
    from extension_shield.api.main import _extract_risk_and_signals

    scored = {
        "scoring_v2": {
            "overall_score": 0,
            "security_score": 0,
            "privacy_score": 0,
            "governance_score": 0,
        },
        "overall_security_score": 88,
        "security_score": 90,
        "privacy_score": 92,
        "governance_score": 93,
    }
    legacy = {
        "scoring_v2": {"decision": "BLOCK"},
        "overall_security_score": 0,
        "security_score": 90,
    }
    older_layer = {
        "scoring_v2": {"overall_score": 88},
        "security_score": 0,
        "overall_security_score": 88,
    }

    assert _extract_risk_and_signals(scored)["risk"] == 0
    assert _extract_risk_and_signals(scored)["signals"] == {"security": 0, "privacy": 0, "gov": 0}
    assert _extract_risk_and_signals(legacy)["risk"] == 0
    assert _extract_risk_and_signals(older_layer)["signals"]["security"] == 0
