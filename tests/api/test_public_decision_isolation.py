"""Exercise public response boundaries with synthetic persisted rows.

Every row here is saved without the signal pack the decision table replays, as
reports from before 2026-12-07 are. No verdict is derived for them from saved
scores, gates or copies: every public route treats them as not scanned, a scan
request rescans them, and nothing from a stored organization decision leaks.
"""

from copy import deepcopy
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from extension_shield.api import main
from extension_shield.governance.decision_refresh import DECISION_VERSION

EXTENSION_ID = "fghijklmnopabcdefghijklmnopabcde"
PRIVATE_REASON = "synthetic-private-policy-reason"


def _row(verdict, authority, gate_results, *, version="2.1.0", reason="Stored finding"):
    scoring = {
        "scoring_version": "2.1.3",
        "overall_score": 89,
        "security_score": 89,
        "privacy_score": 89,
        "governance_score": 89,
        "overall_confidence": 0.8,
        "decision": "ALLOW",
        "gate_results": gate_results,
        "coverage_cap_applied": False,
    }
    if any(
        isinstance(gate, dict) and gate.get("triggered") is True and gate.get("decision") == "BLOCK"
        for gate in gate_results
    ):
        scoring["decision"] = "BLOCK"
    elif verdict == "NEEDS_REVIEW":
        scoring["decision"] = "NEEDS_REVIEW"
    bundle = {
        "decision": {
            "decision_version": version,
            "final_verdict": verdict,
            "final_authority": authority,
            "final_reasons": [reason],
        },
        "scoring_v2": scoring,
        "store_listing": {"extraction": {"status": "ok"}},
        "facts": {},
        "signals": {"signals": []},
        "context": {"rulepacks": ["ENTERPRISE_GOV_BASELINE"]},
    }
    return {
        "extension_id": EXTENSION_ID,
        "extension_name": "Synthetic audit fixture",
        "status": "completed",
        "visibility": "public",
        "source": "webstore",
        "security_score": 89,
        "risk_level": "medium",
        "scoring_v2": scoring,
        "final_verdict": verdict,
        "governance_verdict": verdict,
        "final_authority": authority,
        "final_reasons": [reason],
        "governance_bundle": bundle,
        "report_view_model": {
            "scorecard": {"score": 89, "one_liner": reason},
            "consumer_insights": {"text": reason},
        },
        "summary": {"summary": reason, "governance_bundle": deepcopy(bundle)},
    }


BLOCK_GATE = {
    "gate_id": "CRITICAL_SAST",
    "triggered": True,
    "decision": "BLOCK",
    "confidence": 1,
    "reasons": ["Baseline finding"],
}
WARN_GATE = {
    "gate_id": "PURPOSE_MISMATCH",
    "triggered": True,
    "decision": "WARN",
    "confidence": 1,
    "reasons": ["Synthetic warning"],
}


def _conflicting():
    row = _row("ALLOW", "score_pass", [], version=DECISION_VERSION)
    row["summary"] = _row("BLOCK", "hard_gate", [BLOCK_GATE], version=DECISION_VERSION)["summary"]
    return row


def _scoped_block():
    row = _row("BLOCK", "org_block", [BLOCK_GATE], reason=PRIVATE_REASON)
    row["organization_decision"] = {"final_verdict": "BLOCK", "final_reasons": [PRIVATE_REASON]}
    return row


def _malformed(bundle):
    row = _row("ALLOW", "score_pass", [])
    row["governance_bundle"] = bundle
    row["summary"] = {"summary": "Stored finding"}
    return row


SCENARIOS = {
    "org_exception_over_block_old": lambda: _row(
        "ALLOW", "org_allow_exception", [BLOCK_GATE], reason=PRIVATE_REASON
    ),
    "org_exception_over_block_current": lambda: _row(
        "ALLOW", "org_allow_exception", [BLOCK_GATE], version=DECISION_VERSION, reason=PRIVATE_REASON
    ),
    "scoped_org_block": _scoped_block,
    "stale_allow_current_version": lambda: _row("ALLOW", "score_pass", [], version=DECISION_VERSION),
    "saved_block_gate": lambda: _row("BLOCK", "hard_gate", [BLOCK_GATE], version=DECISION_VERSION),
    "warning_gate": lambda: _row("NEEDS_REVIEW", "score_threshold", [WARN_GATE]),
    "conflicting_copies": _conflicting,
    "bundle_none": lambda: _malformed(None),
    "bundle_invalid": lambda: _malformed("invalid"),
    "bundle_list": lambda: _malformed([]),
}


def _call(route, row, *, cached=None, headers=None):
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
        if route == "batch":
            response = client.post(
                "/api/scan/batch-results", json={"extension_ids": [EXTENSION_ID]}, headers=headers
            )
        elif route == "recent":
            response = client.get("/api/recent?limit=1", headers=headers)
        elif route == "history":
            response = client.get("/api/history", headers={"Authorization": "Bearer synthetic"})
        elif route == "soft_detail":
            response = client.get(
                f"/api/scan/results/{EXTENSION_ID}", headers={"X-Prefer-Soft-NotFound": "true"}
            )
        else:
            endpoint = {"detail": "results", "enforcement": "enforcement_bundle", "pdf": "report"}[route]
            response = client.get(f"/api/scan/{endpoint}/{EXTENSION_ID}", headers=headers)
        return response, dict(main.scan_results)


ROUTES = ["detail", "soft_detail", "batch", "enforcement", "pdf", "recent", "history"]

# The baseline verdict an older report keeps: a block only from a validated saved
# block gate (never from an organization's decision or a saved score), else review.
EXPECTED = {
    "org_exception_over_block_old": "BLOCK",
    "org_exception_over_block_current": "BLOCK",
    "scoped_org_block": "BLOCK",
    "stale_allow_current_version": "NEEDS_REVIEW",
    "saved_block_gate": "BLOCK",
    "warning_gate": "NEEDS_REVIEW",
    "conflicting_copies": "BLOCK",
    "bundle_none": "NEEDS_REVIEW",
    "bundle_invalid": "NEEDS_REVIEW",
    "bundle_list": "NEEDS_REVIEW",
}


def _served_body(route, response):
    assert response.status_code == 200
    if route == "pdf":
        assert response.content.startswith(b"%PDF")
        return None
    body = response.json()
    if route == "batch":
        return body[EXTENSION_ID]
    if route == "recent":
        (body,) = body["recent"]
    elif route == "history":
        (body,) = body["history"]
    return body


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("scenario", sorted(SCENARIOS))
def test_a_report_without_its_pack_keeps_its_baseline_verdict(route, scenario):
    response, _ = _call(route, SCENARIOS[scenario]())

    body = _served_body(route, response)
    assert PRIVATE_REASON not in response.text
    assert "org_allow_exception" not in response.text
    if body is None:
        return
    expected = EXPECTED[scenario]
    assert body.get("verdict", body.get("final_verdict")) == expected
    assert not body.get("needs_rescan")
    if route in ("detail", "soft_detail"):
        assert body["rescan_needed"] is True
        reasons = body["governance_bundle"]["decision"]["final_reasons"]
        assert reasons[0].startswith("Rescan needed") is (expected == "NEEDS_REVIEW")
        assert "assessments" not in body


@pytest.mark.parametrize("route", ["detail", "batch"])
def test_a_cached_copy_of_such_a_report_is_replayed(route):
    row = SCENARIOS["stale_allow_current_version"]()
    response, _ = _call(route, row, cached={EXTENSION_ID: deepcopy(row)})

    assert _served_body(route, response)["final_verdict"] == "NEEDS_REVIEW"


@pytest.mark.parametrize("scenario", sorted(SCENARIOS))
def test_a_scan_request_does_not_rescan_it_during_the_hold(scenario):
    # Served with its baseline verdict and marked rescan_needed; production
    # rescans of older reports are on hold (see test_older_report_rescan_hold).
    assert main._report_needs_rescan(SCENARIOS[scenario]()) is False


def test_an_organization_view_of_a_report_with_its_pack_is_still_served():
    """Hiding reads the replay, not the scope: a scoped view the table decided stays."""
    from extension_shield.api.payload_helpers import needs_rescan

    view = {"governance_bundle": {"decision": {"final_verdict": "BLOCK", "deciding_row": "R3"}}}
    assert needs_rescan(view, scoped=True) is False


@pytest.mark.parametrize("endpoint", ["batch", "enforcement_bundle", "report"])
def test_public_lookup_rejects_private_scan_before_projecting_policy(endpoint):
    row = _row("ALLOW", "org_allow_exception", [], reason=PRIVATE_REASON)
    row.update(visibility="private", user_id="different-owner")
    with patch.object(main, "db") as db, patch.dict(main.scan_results, {}, clear=True):
        db.get_scan_result.return_value = row
        client = TestClient(main.app)
        if endpoint == "batch":
            result = client.post("/api/scan/batch-results", json={"extension_ids": [EXTENSION_ID]})
            assert result.json()[EXTENSION_ID] == {"_st": "not_found"}
        else:
            result = client.get(f"/api/scan/{endpoint}/{EXTENSION_ID}")
            assert result.status_code == 404
    assert PRIVATE_REASON not in result.text


@pytest.mark.parametrize("endpoint", ["results", "enforcement_bundle", "report", "batch"])
@pytest.mark.parametrize("stored", ["not-json", "[]"])
def test_malformed_result_file_is_rejected_without_deleting_it(tmp_path, endpoint, stored):
    path = tmp_path / f"{EXTENSION_ID}_results.json"
    path.write_text(stored)
    with (
        patch.object(main, "db") as db,
        patch.object(main, "RESULTS_DIR", tmp_path),
        patch.dict(main.scan_results, {}, clear=True),
    ):
        db.get_scan_result.return_value = None
        client = TestClient(main.app, raise_server_exceptions=False)
        if endpoint == "batch":
            response = client.post(
                "/api/scan/batch-results", json={"extension_ids": [EXTENSION_ID]}
            )
            assert response.json()[EXTENSION_ID] == {"_st": "not_found"}
        else:
            response = client.get(f"/api/scan/{endpoint}/{EXTENSION_ID}")
            assert response.status_code == 422
    assert path.read_text() == stored


# --- Organization markers on a report that still has its evidence ---------------
# The table decides it from the saved pack; the marker only narrows the view to
# the verdict and generic text. It is never hidden for the marker alone.

from tests.api.stored_scan import stored_scan  # noqa: E402
from tests.scoring.utils import (  # noqa: E402
    make_clean_signal_pack,
    make_critical_sast_signal_pack,
)


def _marked(row, marker):
    if marker == "stray_summary_org_policy":
        row["summary"] = {"summary": "Stored finding", "org_policy": {"note": PRIVATE_REASON}}
    elif marker == "org_block":
        row.update(final_authority="org_block", final_reasons=[PRIVATE_REASON])
        row["organization_decision"] = {"final_verdict": "BLOCK", "final_reasons": [PRIVATE_REASON]}
    elif marker == "org_allow_exception":
        row.update(
            final_verdict="ALLOW", final_authority="org_allow_exception", final_reasons=[PRIVATE_REASON]
        )
        row["organization_decision"] = {"final_verdict": "ALLOW", "final_reasons": [PRIVATE_REASON]}
    return row


MARKERS = ["stray_summary_org_policy", "org_block", "org_allow_exception"]
PACKS = {"critical_sast": make_critical_sast_signal_pack, "clean": make_clean_signal_pack}


@pytest.mark.parametrize("route", ROUTES)
@pytest.mark.parametrize("marker", MARKERS)
@pytest.mark.parametrize("pack", sorted(PACKS))
def test_a_marked_report_with_its_pack_is_served_by_the_table(monkeypatch, route, marker, pack):
    row = stored_scan(monkeypatch, PACKS[pack](), extension_id=EXTENSION_ID)
    expected = row["governance_bundle"]["decision"]["final_verdict"]
    if pack == "critical_sast":
        assert expected == "BLOCK"
    row = _marked(row, marker)
    response, _ = _call(route, row)

    assert response.status_code == 200
    assert main._report_needs_rescan(row) is False
    if route == "pdf":
        assert response.headers["content-type"].startswith("application/pdf")
        return
    assert PRIVATE_REASON not in response.text
    assert "org_allow_exception" not in response.text
    body = response.json()
    if route == "batch":
        body = body[EXTENSION_ID]
    elif route == "recent":
        (body,) = body["recent"]
    elif route == "history":
        (body,) = body["history"]
        assert not body.get("needs_rescan")
    if route == "enforcement":
        assert body.get("verdict", body.get("final_verdict")) == expected, body
    elif route in ("detail", "soft_detail", "batch"):
        assert body["final_verdict"] == expected
        assert body["governance_bundle"]["decision"]["deciding_row"]
