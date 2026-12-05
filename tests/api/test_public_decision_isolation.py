"""Exercise public response boundaries with synthetic persisted rows."""

from copy import deepcopy
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from extension_shield.api import main
from extension_shield.api.database import _promote_summary_fields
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


def _get(route, row, *, headers=None):
    with patch.object(main, "db") as db, patch.dict(main.scan_results, {}, clear=True):
        db.get_scan_result.side_effect = lambda _: deepcopy(row)
        db.get_recent_scans.return_value = [deepcopy(row)]
        client = TestClient(main.app, raise_server_exceptions=False)
        if route == "batch":
            response = client.post(
                "/api/scan/batch-results", json={"extension_ids": [EXTENSION_ID]}, headers=headers
            )
        elif route == "recent":
            response = client.get("/api/recent?limit=1", headers=headers)
        else:
            endpoint = "results" if route == "detail" else "enforcement_bundle"
            response = client.get(f"/api/scan/{endpoint}/{EXTENSION_ID}", headers=headers)
    assert response.status_code == 200
    payload = response.json()
    if route == "batch":
        payload = payload[EXTENSION_ID]
    elif route == "recent":
        payload = payload["recent"][0]
    bundle = payload["bundle"] if route == "enforcement" else payload["governance_bundle"]
    return payload, bundle["decision"], response.text


@pytest.mark.parametrize("route", ["detail", "batch", "enforcement", "recent"])
@pytest.mark.parametrize("version", ["2.1.0", DECISION_VERSION])
def test_public_org_exception_cannot_override_baseline_block(route, version):
    row = _row(
        "ALLOW",
        "org_allow_exception",
        [
            {
                "gate_id": "CRITICAL_SAST",
                "triggered": True,
                "decision": "BLOCK",
                "confidence": 1,
                "reasons": ["Baseline finding"],
            }
        ],
        version=version,
        reason=PRIVATE_REASON,
    )

    payload, decision, body = _get(route, row, headers={"X-Organization-ID": "unrelated"})
    assert decision["final_verdict"] == "BLOCK"
    assert decision["final_authority"] == "hard_gate"
    assert payload.get("final_verdict", payload.get("verdict")) == "BLOCK"
    assert PRIVATE_REASON not in body
    assert "org_allow_exception" not in body


@pytest.mark.parametrize("private", [False, True])
def test_authenticated_history_uses_baseline_for_scoped_results(private):
    scoped = _row(
        "ALLOW",
        "org_allow_exception",
        [{"gate_id": "CRITICAL_SAST", "triggered": True, "decision": "BLOCK", "confidence": 1, "reasons": [PRIVATE_REASON]}],
        reason=PRIVATE_REASON,
    )
    scoped["unavailable"] = True
    scoped["rescan_reason"] = "failed"
    original = deepcopy(scoped)
    baseline = _row("ALLOW", "score_pass", [])
    with (
        patch.object(main, "db") as db,
        patch.object(main, "_get_current_user_id", return_value="test-history-user"),
        patch("extension_shield.utils.mode.get_feature_flags") as flags,
    ):
        flags.return_value.history_enabled = True
        db.get_user_scan_history.return_value = [scoped, baseline]
        path = "/api/history/private" if private else "/api/history"

        response = TestClient(main.app).get(path, headers={"Authorization": "Bearer synthetic"})

        kwargs = {"private_only": True} if private else {}
        db.get_user_scan_history.assert_called_once_with(
            user_id="test-history-user", limit=50, **kwargs
        )

    assert response.status_code == 200
    assert scoped == original
    result = response.json()
    assert result["total"] == 2
    item, unchanged = result["history"]
    assert unchanged["final_verdict"] == "NEEDS_REVIEW"
    assert unchanged["governance_bundle"]["decision"]["replay_status"] == "incomplete"
    assert unchanged["overall_security_score"] == baseline["security_score"]
    assert item["final_verdict"] == item["governance_verdict"] == "BLOCK"
    assert item["risk_level"] == "high"
    assert item["security_score"] == 89
    assert item["unavailable"] is True
    assert item["rescan_reason"] == "failed"
    assert PRIVATE_REASON not in response.text
    assert "org_allow_exception" not in response.text


@pytest.mark.parametrize("route", ["detail", "batch", "enforcement"])
@pytest.mark.parametrize("reasons", [[], 1])
def test_incomplete_warning_neither_clears_nor_crashes(route, reasons):
    row = _row(
        "NEEDS_REVIEW",
        "score_threshold",
        [{"triggered": True, "decision": "WARN", "confidence": 0.8, "reasons": reasons}],
    )

    _, decision, _ = _get(route, row)
    assert decision["final_verdict"] == "NEEDS_REVIEW"
    assert decision.get("decision_version") != DECISION_VERSION


@pytest.mark.parametrize(
    "field,value",
    [
        ("gate_results", None),
        ("gate_results", "malformed"),
        ("gate_results", [{"triggered": "true", "decision": "BLOCK", "reasons": ["unverified"]}]),
        ("gate_results", [{"triggered": False, "decision": "WARN", "reasons": ["Contradiction"]}]),
        ("gate_results", [{"triggered": True, "decision": "INVALID", "reasons": ["Malformed"]}]),
        ("overall_confidence", None),
        ("overall_confidence", True),
        ("overall_confidence", "0.9"),
        ("overall_confidence", float("nan")),
        ("overall_confidence", float("inf")),
        ("overall_confidence", 1.01),
        ("security_score", None),
        ("security_score", 101),
        ("privacy_score", "unavailable"),
        ("governance_score", -1),
        ("overall_score", float("inf")),
        ("overall_score", 89.5),
        ("coverage_review_reasons", "malformed"),
        ("coverage_review_reasons", [None, ""]),
        ("coverage_review_reasons", ["  "]),
        ("coverage_cap_applied", "false"),
    ],
)
def test_current_invalid_evidence_cannot_use_existing_allow(field, value):
    row = _row("ALLOW", "score_pass", [], version=DECISION_VERSION)
    row.pop("summary")
    row["scoring_v2"][field] = value

    payload, decision, _ = _get("detail", row)
    assert payload["final_verdict"] == decision["final_verdict"] == "NEEDS_REVIEW"
    assert decision["replay_status"] == "incomplete"
    assert "decision_version" not in decision


def test_historical_aggregates_do_not_prove_independent_coverage():
    clean = _row("ALLOW", "score_pass", [])
    _, decision, _ = _get("detail", clean)
    assert decision["final_verdict"] == "NEEDS_REVIEW"
    assert decision["replay_status"] == "incomplete"
    for field in ("gate_results", "overall_confidence", "coverage_cap_applied"):
        row = deepcopy(clean)
        row.pop("summary")
        row["scoring_v2"].pop(field)
        _, decision, _ = _get("detail", row)
        assert decision["final_verdict"] == "NEEDS_REVIEW"
        assert "decision_version" not in decision


def test_contradictory_modern_coverage_and_legacy_indicators_require_review():
    row = _row("ALLOW", "score_pass", [], version=DECISION_VERSION)
    row.pop("summary")
    row["scoring_v2"].update(
        coverage_review_reasons=[], coverage_cap_applied=True, coverage_cap_reason="SAST missing"
    )

    _, decision, _ = _get("detail", row)
    assert decision["final_verdict"] == "NEEDS_REVIEW"
    assert "SAST missing" in decision["final_reasons"]
    assert "decision_version" not in decision


def test_valid_baseline_gate_survives_bad_aggregate_scores():
    row = _row(
        "ALLOW",
        "org_allow_exception",
        [{"gate_id": "CRITICAL_SAST", "triggered": True, "decision": "BLOCK", "confidence": 0.9, "reasons": ["Valid independent code finding"]}],
        reason=PRIVATE_REASON,
    )
    row.pop("summary")
    row["scoring_v2"].update(overall_score=float("inf"), overall_confidence=None)

    _, decision, body = _get("enforcement", row)
    assert decision["final_verdict"] == "BLOCK"
    assert decision["final_authority"] == "hard_gate"
    assert decision["replay_status"] == "incomplete"
    assert "decision_version" not in decision
    assert PRIVATE_REASON not in body


def test_unverified_baseline_does_not_inherit_stored_organization_block():
    row = _row("BLOCK", "org_block", [], reason=PRIVATE_REASON)

    payload, decision, body = _get("detail", row)
    assert decision["final_verdict"] == "NEEDS_REVIEW"
    assert decision["final_authority"] == "score_threshold"
    assert decision["replay_status"] == "incomplete"
    assert payload["risk_and_signals"]["risk"] == 89
    assert PRIVATE_REASON not in body


def test_conflicting_scope_copies_cannot_use_clean_top_level_snapshot_to_clear():
    row = _row("ALLOW", "score_pass", [], version=DECISION_VERSION)
    scoped = _row(
        "ALLOW",
        "org_allow_exception",
        [{"gate_id": "CRITICAL_SAST", "triggered": True, "decision": "BLOCK", "confidence": 1, "reasons": [PRIVATE_REASON]}],
        reason=PRIVATE_REASON,
    )
    row["summary"] = scoped["summary"]

    _, decision, body = _get("detail", row)
    assert decision["final_verdict"] == "BLOCK"
    assert decision["replay_status"] == "incomplete"
    assert "decision_version" not in decision
    assert PRIVATE_REASON not in body


def test_incomplete_scoped_history_discards_report_copy_and_does_not_rewrite_cache():
    row = _row("ALLOW", "org_allow_exception", [], reason=PRIVATE_REASON)
    row["governance_bundle"].pop("scoring_v2")
    row["summary"]["governance_bundle"].pop("scoring_v2")
    original = deepcopy(row)
    client = TestClient(main.app)
    with patch.dict(main.scan_results, {EXTENSION_ID: row}, clear=True):
        for _ in range(2):
            response = client.get(f"/api/scan/results/{EXTENSION_ID}")
            assert response.status_code == 200
            body = response.json()
            decision = body["governance_bundle"]["decision"]
            assert body["final_verdict"] == "NEEDS_REVIEW"
            assert "decision_version" not in decision
            assert PRIVATE_REASON not in response.text
            assert body["report_view_model"]["consumer_insights"] == {}
        assert main.scan_results[EXTENSION_ID] == original


def test_authenticated_unrelated_viewer_receives_only_baseline_and_pdf_copy():
    row = _row(
        "ALLOW",
        "org_allow_exception",
        [{"gate_id": "CRITICAL_SAST", "triggered": True, "decision": "BLOCK", "confidence": 1, "reasons": [PRIVATE_REASON]}],
        reason=PRIVATE_REASON,
    )
    generate = main.ReportGenerator.generate_pdf
    captured = []

    def render(generator, data):
        captured.append(generator._resolve_authoritative_verdict(data))
        assert PRIVATE_REASON not in repr(data)
        return generate(generator, data)

    with (
        patch.object(main, "db") as db,
        patch.object(main, "_get_current_user_id", return_value="synthetic-unrelated-user"),
        patch.object(main.ReportGenerator, "generate_pdf", new=render),
        patch.dict(main.scan_results, {}, clear=True),
    ):
        db.get_scan_result.side_effect = lambda _: deepcopy(row)
        client = TestClient(main.app, headers={"Authorization": "Bearer synthetic"})
        detail = client.get(f"/api/scan/results/{EXTENSION_ID}")
        pdf = client.get(f"/api/scan/report/{EXTENSION_ID}")

    assert detail.json()["final_verdict"] == "BLOCK"
    assert pdf.status_code == 200
    assert pdf.content.startswith(b"%PDF")
    assert captured[0]["verdict"] == "BLOCK"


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


@pytest.mark.parametrize("route", ["detail", "batch", "enforcement", "recent"])
def test_conflicting_baseline_bundles_do_not_erase_positive_block(route):
    row = _row("ALLOW", "score_pass", [], version=DECISION_VERSION)
    blocked = _row(
        "BLOCK",
        "hard_gate",
        [
            {
                "gate_id": "CRITICAL_SAST",
                "triggered": True,
                "decision": "BLOCK",
                "confidence": 1,
                "reasons": ["Baseline finding"],
            }
        ],
        version=DECISION_VERSION,
    )
    row["summary"] = blocked["summary"]

    _, decision, _ = _get(route, row)
    assert decision["final_verdict"] == "BLOCK"
    assert decision["final_authority"] == "hard_gate"
    assert decision["replay_status"] == "incomplete"
    assert "decision_version" not in decision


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


@pytest.mark.parametrize("route", ["detail", "batch", "enforcement"])
def test_scoring_only_allow_cannot_clear_unreplayable_baseline(route):
    row = _row("ALLOW", "score_pass", [], version=DECISION_VERSION)
    for key in (
        "final_verdict",
        "governance_verdict",
        "final_authority",
        "final_reasons",
        "governance_bundle",
        "summary",
    ):
        row.pop(key)

    _, decision, _ = _get(route, row)
    assert decision["final_verdict"] == "NEEDS_REVIEW"
    assert "decision_version" not in decision


def test_scope_marker_in_database_row_is_checked_before_hydration():
    row = _row("ALLOW", "score_pass", [], reason=PRIVATE_REASON)
    row["organization_decision"] = {"final_verdict": "ALLOW"}

    _, decision, body = _get("detail", row)
    assert decision["final_verdict"] == "NEEDS_REVIEW"
    assert decision["replay_status"] == "incomplete"
    assert PRIVATE_REASON not in body


def test_conflicting_copies_remain_qualified_on_repeated_reads():
    row = _row("ALLOW", "score_pass", [], version=DECISION_VERSION)
    blocked = _row(
        "BLOCK",
        "hard_gate",
        [
            {
                "gate_id": "CRITICAL_SAST",
                "triggered": True,
                "decision": "BLOCK",
                "confidence": 1,
                "reasons": ["Baseline finding"],
            }
        ],
    )
    row["summary"] = blocked["summary"]
    original = deepcopy(row)
    client = TestClient(main.app)
    with patch.dict(main.scan_results, {EXTENSION_ID: row}, clear=True):
        for endpoint in ("results", "enforcement_bundle", "results"):
            response = client.get(f"/api/scan/{endpoint}/{EXTENSION_ID}")
            assert response.status_code == 200
            body = response.json()
            decision = (body.get("governance_bundle") or body["bundle"])["decision"]
            assert decision["final_verdict"] == "BLOCK"
            assert decision["replay_status"] == "incomplete"
            assert "decision_version" not in decision
        assert main.scan_results[EXTENSION_ID] == original


@pytest.mark.parametrize(
    "context", [{}, {"rulepacks": []}, {"rulepacks": [1]}, {"rulepacks": ["unknown-rulepack"]}]
)
def test_missing_or_unavailable_baseline_rulepack_selection_requires_review(context):
    row = _row("ALLOW", "org_allow_exception", [], version=DECISION_VERSION)
    row.pop("summary")
    row["governance_bundle"]["context"] = context
    _, decision, _ = _get("detail", row)
    assert decision["final_verdict"] == "NEEDS_REVIEW"
    assert decision["replay_status"] == "incomplete"
    assert "decision_version" not in decision


@pytest.mark.parametrize("route", ["detail", "batch", "enforcement"])
def test_database_promotion_preserves_scoped_copy_for_projection(route):
    row = _row(
        "ALLOW",
        "org_allow_exception",
        [{"gate_id": "CRITICAL_SAST", "triggered": True, "decision": "BLOCK", "confidence": 1, "reasons": [PRIVATE_REASON]}],
        reason=PRIVATE_REASON,
    )
    row["summary"] = _row("ALLOW", "score_pass", [])["summary"]
    _promote_summary_fields(row)
    _, decision, body = _get(route, row)
    assert decision["final_verdict"] == "BLOCK"
    assert PRIVATE_REASON not in body


@pytest.mark.parametrize("route", ["detail", "batch"])
@pytest.mark.parametrize("scorecard", [{"score": 89}, []])
def test_incomplete_replay_replaces_cached_allow_copy(route, scorecard):
    row = _row(
        "ALLOW",
        "score_pass",
        [{"triggered": True, "decision": "WARN", "confidence": 0.8, "reasons": []}],
        version=DECISION_VERSION,
    )
    stale_headline = "Cached safe to install headline"
    row["report_view_model"] = {
        "scorecard": scorecard,
        "consumer_insights": {"legacy_verdict": stale_headline},
        "unified_summary": {"headline": stale_headline},
    }

    payload, decision, body = _get(route, row)
    assert decision["final_verdict"] == "NEEDS_REVIEW"
    assert stale_headline not in body
    assert payload["report_view_model"]["unified_summary"]["headline"].startswith(
        "Do not install yet"
    )


@pytest.mark.parametrize("route", ["detail", "batch", "enforcement", "recent"])
def test_scoped_decision_cannot_drop_recorded_insufficient_data(route):
    row = _row("ALLOW", "org_allow_exception", [], version=DECISION_VERSION, reason=PRIVATE_REASON)
    row.pop("summary")
    row["scoring_v2"].update(coverage_review_reasons=[], insufficient_data=False)
    row["governance_bundle"]["decision"]["insufficient_data"] = True

    _, decision, body = _get(route, row)
    assert decision["final_verdict"] == "NEEDS_REVIEW"
    assert decision["replay_status"] == "incomplete"
    assert "decision_version" not in decision
    assert PRIVATE_REASON not in body


@pytest.mark.parametrize("route", ["detail", "batch", "enforcement"])
@pytest.mark.parametrize("scoring_location", ["top_level", "tagged_nested"])
def test_scoped_partial_record_preserves_positive_gate(route, scoring_location):
    row = _row(
        "ALLOW",
        "org_allow_exception",
        [{"gate_id": "CRITICAL_SAST", "triggered": True, "decision": "BLOCK", "confidence": 1, "reasons": [PRIVATE_REASON]}],
        version=DECISION_VERSION,
        reason=PRIVATE_REASON,
    )
    row.pop("summary")
    if scoring_location == "top_level":
        row.pop("governance_bundle")
    else:
        row["scoring_v2"]["decision_authority"] = "org_allow_exception"
        row.pop("scoring_v2")

    _, decision, body = _get(route, row)
    assert decision["final_verdict"] == "BLOCK"
    assert decision["final_authority"] == "hard_gate"
    assert decision["replay_status"] == "incomplete"
    assert "decision_version" not in decision
    assert PRIVATE_REASON not in body


@pytest.mark.parametrize("route", ["detail", "batch", "enforcement", "recent"])
@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("scoped", [False, True])
def test_disputed_block_uses_adr_precedence_without_version_stamp(route, reverse, scoped):
    threshold = _row("BLOCK", "score_threshold", [], version=DECISION_VERSION)
    threshold["scoring_v2"]["security_score"] = 20
    gate = _row(
        "BLOCK",
        "hard_gate",
        [{"gate_id": "CRITICAL_SAST", "triggered": True, "decision": "BLOCK", "confidence": 1, "reasons": ["Synthetic gate"]}],
        version=DECISION_VERSION,
    )
    row, other = (gate, threshold) if reverse else (threshold, gate)
    row["summary"]["governance_bundle"] = other["governance_bundle"]
    if scoped:
        row["organization_decision"] = {"final_verdict": "ALLOW", "final_reasons": [PRIVATE_REASON]}

    _, decision, body = _get(route, row)
    assert decision["final_verdict"] == "BLOCK"
    assert decision["final_authority"] == "hard_gate"
    assert decision["replay_status"] == "incomplete"
    assert "decision_version" not in decision
    assert PRIVATE_REASON not in body


@pytest.mark.parametrize("route", ["detail", "batch", "recent", "enforcement"])
@pytest.mark.parametrize("scope", ["baseline", "organization"])
def test_incomplete_nested_snapshot_preserves_legacy_gate(route, scope):
    row = _row(
        "ALLOW",
        "score_pass" if scope == "baseline" else "org_allow_exception",
        [{"gate_id": "CRITICAL_SAST", "triggered": True, "decision": "BLOCK", "confidence": 1, "reasons": ["Synthetic gate"]}],
        version=DECISION_VERSION,
    )
    row.pop("summary")
    row["governance_bundle"]["scoring_v2"] = {}

    _, decision, _ = _get(route, row)
    assert decision["final_verdict"] == "BLOCK"
    assert decision["final_authority"] == "hard_gate"
    assert decision["replay_status"] == "incomplete"
    assert "decision_version" not in decision


@pytest.mark.parametrize("route", ["detail", "batch", "recent"])
@pytest.mark.parametrize("bundle", [None, "invalid", []])
def test_missing_or_malformed_bundle_is_qualified_without_failing(route, bundle):
    row = _row("ALLOW", "score_pass", [], version=DECISION_VERSION)
    for key in (
        "final_verdict",
        "governance_verdict",
        "final_authority",
        "final_reasons",
        "summary",
    ):
        row.pop(key)
    row["scoring_v2"].pop("decision")
    row["governance_bundle"] = bundle

    _, decision, _ = _get(route, row)
    assert decision["final_verdict"] == "NEEDS_REVIEW"
    assert decision["replay_status"] == "incomplete"
    assert "decision_version" not in decision


@pytest.mark.parametrize("scoped", [False, True])
def test_valid_snapshot_cannot_stamp_through_malformed_duplicate(scoped):
    row = _row(
        "ALLOW", "org_allow_exception" if scoped else "score_pass", [], version=DECISION_VERSION
    )
    row["summary"]["governance_bundle"] = "malformed"
    _, decision, _ = _get("detail", row)
    assert decision["final_verdict"] == "NEEDS_REVIEW"
    assert decision["replay_status"] == "incomplete"
    assert "decision_version" not in decision
