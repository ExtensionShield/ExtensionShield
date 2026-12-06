from typing import Any, Dict
from unittest.mock import MagicMock, patch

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


def test_block_result_and_recent_risk_labels_are_not_safe():
    client = TestClient(app)
    ext_id = "abcdefghijklmnopabcdefghijklmnop"
    scan_results.pop(ext_id, None)
    row = _row(ext_id, "BLOCK", "low", 86)

    with patch("extension_shield.api.main.db") as mock_db:
        mock_db.get_scan_result = MagicMock(return_value=row)
        mock_db.get_recent_scans = MagicMock(return_value=[dict(row)])

        result_response = client.get(f"/api/scan/results/{ext_id}")
        recent_response = client.get("/api/recent?limit=1")

    assert result_response.status_code == 200
    assert recent_response.status_code == 200
    assert result_response.json()["overall_risk"] not in {"low", "none"}
    assert recent_response.json()["recent"][0]["risk_level"] not in {"low", "none"}
    assert (
        result_response.json()["overall_risk"] == recent_response.json()["recent"][0]["risk_level"]
    )


def test_needs_review_result_and_recent_risk_labels_are_at_least_medium():
    client = TestClient(app)
    ext_id = "bcdefghijklmnopabcdefghijklmnopa"
    scan_results.pop(ext_id, None)
    row = _row(ext_id, "NEEDS_REVIEW", "low", 94)

    with patch("extension_shield.api.main.db") as mock_db:
        mock_db.get_scan_result = MagicMock(return_value=row)
        mock_db.get_recent_scans = MagicMock(return_value=[dict(row)])

        result_response = client.get(f"/api/scan/results/{ext_id}")
        recent_response = client.get("/api/recent?limit=1")

    assert result_response.status_code == 200
    assert recent_response.status_code == 200
    assert result_response.json()["overall_risk"] == "medium"
    assert recent_response.json()["recent"][0]["risk_level"] == "medium"


def test_unverified_allow_carries_review_risk_label():
    client = TestClient(app)
    ext_id = "cdefghijklmnopabcdefghijklmnopab"
    scan_results.pop(ext_id, None)
    row = _row(ext_id, "ALLOW", "low", 92)
    row["scoring_v2"]["decision"] = "ALLOW"
    row["governance_bundle"].update(
        scoring_v2={
            **row["scoring_v2"],
            "security_score": 92,
            "privacy_score": 92,
            "governance_score": 92,
            "overall_confidence": 0.9,
            "gate_results": [],
            "coverage_cap_applied": False,
        },
        facts={},
        context={"rulepacks": ["ENTERPRISE_GOV_BASELINE"]},
        signals=[],
        store_listing={"extraction": {"status": "ok"}},
    )

    with patch("extension_shield.api.main.db") as mock_db:
        mock_db.get_scan_result = MagicMock(return_value=row)
        mock_db.get_recent_scans = MagicMock(return_value=[dict(row)])

        result_response = client.get(f"/api/scan/results/{ext_id}")
        recent_response = client.get("/api/recent?limit=1")

    assert result_response.status_code == 200
    assert recent_response.status_code == 200
    assert result_response.json()["overall_risk"] == "medium"
    assert recent_response.json()["recent"][0]["risk_level"] == "medium"


def test_conflicting_aliases_are_reconciled_with_nested_authority_on_detail_and_recent():
    from copy import deepcopy

    from extension_shield.governance.decision_refresh import DECISION_VERSION
    from extension_shield.scoring.engine import ScoringEngine

    ext_id = "cdefghijklmnopabcdefghijklmnopac"
    row = _row(ext_id, "BLOCK", "medium")
    row.update(
        final_verdict="ALLOW",
        governance_verdict="NEEDS_REVIEW",
        decision_authority="score_pass",
        final_reasons=["stale alias"],
    )
    row["scoring_v2"].update(
        scoring_version=ScoringEngine.VERSION,
        security_score=86,
        privacy_score=86,
        governance_score=86,
        decision_authority="score_pass",
    )
    row["governance_bundle"]["decision"].update(
        decision_version=DECISION_VERSION, final_authority="hard_gate"
    )
    row["governance_bundle"].update(
        scoring_v2={
            **row["scoring_v2"],
            "overall_confidence": 0.9,
            "coverage_cap_applied": False,
            "gate_results": [
                {"gate_id": "CRITICAL_SAST", "triggered": True, "decision": "BLOCK", "confidence": 1, "reasons": ["fixture"]}
            ],
        },
        facts={},
        context={"rulepacks": ["ENTERPRISE_GOV_BASELINE"]},
        signals=[],
        store_listing={"extraction": {"status": "ok"}},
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

    assert (detail.status_code, from_memory.status_code, recent.status_code) == (200, 200, 200)
    detail_row = detail.json()
    recent_row = recent.json()["recent"][0]
    for result in (detail_row, from_memory.json(), recent_row):
        assert result["final_verdict"] == result["governance_verdict"] == "BLOCK"
        assert result["final_authority"] == result["decision_authority"] == "hard_gate"
        assert "fixture" in result["final_reasons"]
        assert result["scoring_v2"]["decision"] == "BLOCK"
        assert result["risk_and_signals"]["risk"] is None
    assert detail_row["overall_risk"] == recent_row["risk_level"] == "high"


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


def test_lightweight_batch_and_enforcement_lookup_replay_stale_coverage():
    from copy import deepcopy

    from extension_shield.governance.decision_refresh import DECISION_VERSION
    from extension_shield.scoring.engine import ScoringEngine

    ext_id = "defghijklmnopabcdefghijklmnopabc"
    row = _row(ext_id, "ALLOW", "low", score=80)
    row["scoring_v2"].update(
        scoring_version=ScoringEngine.VERSION,
        security_score=90,
        privacy_score=90,
        governance_score=90,
        decision="NEEDS_REVIEW",
        overall_confidence=0.9,
        coverage_cap_applied=True,
        coverage_cap_reason="SAST coverage missing",
        gate_results=[],
    )
    row["governance_bundle"].update(
        scoring_v2=deepcopy(row["scoring_v2"]),
        store_listing={"extraction": {"status": "ok"}},
        facts={},
        context={"rulepacks": ["ENTERPRISE_GOV_BASELINE"]},
        signals=[],
    )
    row["governance_bundle"]["decision"].update(
        decision_version="2.1.0", final_authority="score_pass"
    )
    scan_results.pop(ext_id, None)
    client = TestClient(app)

    with patch("extension_shield.api.main.db") as mock_db:
        mock_db.get_scan_result.side_effect = lambda _: deepcopy(row)
        batch = client.post("/api/scan/batch-results", json={"extension_ids": [ext_id]})
        scan_results.pop(ext_id, None)
        enforcement = client.get(f"/api/scan/enforcement_bundle/{ext_id}")
        mock_db.update_scan_summary.assert_not_called()

    assert batch.status_code == enforcement.status_code == 200
    result = batch.json()[ext_id]
    assert result["final_verdict"] == "NEEDS_REVIEW"
    assert result["risk_and_signals"]["risk"] is None
    assert result["overall_risk"] == "medium"
    assert enforcement.json()["verdict"] == "NEEDS_REVIEW"
    assert enforcement.json()["bundle"]["decision"]["replay_status"] == "incomplete"


def test_recent_backfill_uses_the_nested_verdict_already_loaded_with_missing_layers():
    from extension_shield.governance.decision_refresh import DECISION_VERSION

    ext_id = "efghijklmnopabcdefghijklmnopabcd"
    full = _row(ext_id, "BLOCK")
    full["governance_bundle"]["decision"].update(
        decision_version=DECISION_VERSION, final_authority="hard_gate"
    )
    full["governance_bundle"]["scoring_v2"] = {
        **full["scoring_v2"],
        "gate_results": [{
            "gate_id": "CRITICAL_SAST", "triggered": True, "decision": "BLOCK",
            "confidence": 1, "reasons": ["Independent block"],
        }],
    }
    full["scoring_v2"].update(security_score=86, privacy_score=86, governance_score=86)
    thin = _row(ext_id, "ALLOW")
    thin.pop("governance_bundle")

    with patch("extension_shield.api.main.db") as mock_db:
        mock_db.get_scan_result.return_value = full
        mock_db.get_recent_scans.return_value = [thin]
        response = TestClient(app).get("/api/recent?limit=1")

    assert response.status_code == 200
    recent = response.json()["recent"][0]
    assert recent["final_verdict"] == "BLOCK"
    assert recent["final_authority"] == "hard_gate"
    assert recent["risk_and_signals"]["risk"] is None
    assert recent["risk_level"] == "high"
