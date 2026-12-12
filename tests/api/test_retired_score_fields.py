"""Phase 7.7: the score fields in docs/scoring/api-score-fields-migration.md are not served.

Storage is unchanged: the engine still runs until phase 7.6, and reports keep the
fields. Only the responses of the listed endpoints change.
"""

from copy import deepcopy
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from extension_shield.api import main
from extension_shield.api.retired_score_fields import (
    BUNDLE_DECISION_FIELDS,
    EXECUTIVE_SUMMARY_FIELDS,
    REPORT_FIELDS,
    SCORECARD_FIELDS,
    SCORING_KEPT,
    SECURITY_FINDINGS_FIELDS,
    STATISTICS_FIELDS,
    strip_report,
)
from tests.api.test_decision_table_fields import (
    EXTENSION_ID,
    LIST_ROUTES,
    _request,
    _row,
    _served_rows,
)
from tests.scoring.test_evidence_bundles import BLOCK_STATE, REVIEW_STATE

KEPT = ("overall_risk", "risk_level", "final_verdict", "final_authority", "final_reasons")


def _assert_no_score(report):
    assert not set(REPORT_FIELDS) & set(report)
    for container in (report, report.get("summary") or {}):
        for scoring in (
            container.get("scoring_v2"),
            (container.get("governance_bundle") or {}).get("scoring_v2"),
        ):
            assert scoring is None or set(scoring) <= set(SCORING_KEPT)
        bundle = container.get("governance_bundle") or {}
        assert not set(BUNDLE_DECISION_FIELDS) & set(bundle.get("decision") or {})
        findings = (bundle.get("facts") or {}).get("security_findings") or {}
        assert not set(SECURITY_FINDINGS_FIELDS) & set(findings)
    assert set(report.get("risk_and_signals") or {}) <= {"total_findings"}
    view = report.get("report_view_model") or {}
    assert not set(SCORECARD_FIELDS) & set(view.get("scorecard") or {})
    assert "why_this_score" not in (view.get("highlights") or {})
    summary = (view.get("raw") or {}).get("executive_summary") or {}
    assert not set(EXECUTIVE_SUMMARY_FIELDS) & set(summary)


@pytest.mark.parametrize("state", [REVIEW_STATE, BLOCK_STATE], ids=["review", "block"])
def test_the_detail_response_carries_no_score(state):
    row = _row(state)
    assert row["scoring_v2"]["overall_score"] is not None  # stored as before
    response, _ = _request("results", row)
    served = response.json()
    _assert_no_score(served)
    for key in KEPT:
        assert key in served
    # The verdict copies stay, equal to the served decision.
    assert served["scoring_v2"]["decision"] == served["final_verdict"]
    assert served["scoring_v2"]["decision_authority"] == served["final_authority"]
    assert served["scoring_v2"]["reasons"] == served["final_reasons"]
    # The score's own reasons are not a copy of the served reasons; they go.
    assert "decision_reasons" not in served["scoring_v2"]


@pytest.mark.parametrize("route", LIST_ROUTES)
def test_list_rows_carry_no_score(route):
    response, _ = _request(route, _row())
    (served,) = _served_rows(route, response)
    _assert_no_score(served)
    assert served["final_verdict"] in ("ALLOW", "NEEDS_REVIEW", "BLOCK")


def test_the_enforcement_bundle_has_no_scoring_block():
    response, _ = _request("enforcement_bundle", _row(BLOCK_STATE))
    body = response.json()
    assert "scoring_v2" not in body["bundle"]
    assert body["verdict"] == body["bundle"]["decision"]["final_verdict"] == "BLOCK"
    assert not set(SECURITY_FINDINGS_FIELDS) & set(
        body["bundle"]["facts"]["security_findings"]
    )


def test_a_cached_report_keeps_its_fields_after_it_is_served():
    row = _row()
    cached = {EXTENSION_ID: deepcopy(row)}
    _, cache = _request("results", row, cached=cached)
    assert cache[EXTENSION_ID]["scoring_v2"]["overall_score"] == row["scoring_v2"]["overall_score"]


def test_statistics_carry_no_score_figures():
    with patch.object(main, "db") as db:
        db.get_statistics.return_value = {
            "total_scans": 2,
            "high_risk_extensions": 1,
            "total_files_analyzed": 3,
            "total_vulnerabilities": 4,
            "avg_security_score": 50,
            "risk_distribution": {"high": 1, "medium": 0, "low": 1},
            "verdict_counts": {"ALLOW": 1, "NEEDS_REVIEW": 0, "BLOCK": 1},
        }
        body = TestClient(main.app).get("/api/statistics").json()
    assert not set(STATISTICS_FIELDS) & set(body)
    assert body == {
        "total_scans": 2,
        "total_files_analyzed": 3,
        "total_vulnerabilities": 4,
        "verdict_counts": {"ALLOW": 1, "NEEDS_REVIEW": 0, "BLOCK": 1},
    }


def test_stripping_keeps_everything_else():
    report = {
        "overall_security_score": 40,
        "overall_risk": "high",
        "insufficient_data": False,
        "total_findings": 3,
        "total_risk_score": 9,
        "risk_and_signals": {"risk": 40, "signals": {"security": 40}, "total_findings": 3},
        "scoring_v2": {"overall_score": 40, "decision": "BLOCK", "reasons": ["r"]},
    }
    assert strip_report(report) == {
        "overall_risk": "high",
        "insufficient_data": False,
        "total_findings": 3,
        "total_risk_score": 9,
        "risk_and_signals": {"total_findings": 3},
        "scoring_v2": {"decision": "BLOCK", "reasons": ["r"]},
    }


def test_a_scoring_block_without_a_verdict_copy_is_removed():
    assert strip_report({"scoring_v2": {"overall_score": 10}}) == {}


def _full_report():
    scoring = {
        "decision": "NEEDS_REVIEW",
        "reasons": ["A reason"],
        "decision_authority": "table_concern",
        "decision_reasons": ["Overall score: 61/100"],
        "overall_score": 61,
    }
    bundle = {
        "scoring_v2": dict(scoring),
        "decision": {"final_verdict": "NEEDS_REVIEW", "v2_overall_score": 61},
        "facts": {"security_findings": {"overall_security_score": 61, "kept": 1}},
        "signal_pack": {"entropy": {"suspected_obfuscation_files": ["a.js"]}},
    }
    view_model = {
        "scorecard": {"score": 61, "kept": 1},
        "highlights": {"why_this_score": ["61"], "kept": 1},
        "raw": {"executive_summary": {"overall_security_score": 61, "kept": 1}},
    }
    return {
        "overall_security_score": 61,
        "scoring_v2": dict(scoring),
        "risk_and_signals": {"risk": 61, "signals": {}, "total_findings": 1},
        "report_view_model": view_model,
        "governance_bundle": bundle,
        "summary": {"security_score": 61, "scoring_v2": dict(scoring), "governance_bundle": deepcopy(bundle)},
        "decision_table": {"findings": [{"id": "c#1"}]},
    }


def test_stripping_never_changes_the_report_it_is_given():
    report = _full_report()
    before = deepcopy(report)
    served = strip_report(report)
    assert report == before
    assert served != before
    assert "overall_security_score" not in served
    assert served["governance_bundle"]["facts"]["security_findings"] == {"kept": 1}


def test_stripping_shares_what_it_does_not_change():
    report = _full_report()
    served = strip_report(report)
    assert served["decision_table"] is report["decision_table"]
    assert (
        served["governance_bundle"]["signal_pack"] is report["governance_bundle"]["signal_pack"]
    )


def test_a_cached_list_keeps_its_fields_after_it_is_served():
    from extension_shield.api.retired_score_fields import strip_batch, strip_rows

    rows = {"recent": [_full_report(), _full_report()]}
    batch = {"a": _full_report()}
    before_rows, before_batch = deepcopy(rows), deepcopy(batch)
    assert "overall_security_score" not in strip_rows(rows, "recent")["recent"][1]
    assert "overall_security_score" not in strip_batch(batch)["a"]
    assert rows == before_rows and batch == before_batch
