import pytest
"""Aggregate metrics use independent scan snapshots and never a score.

The score average, the score-based risk distribution and the high-risk count were
removed from the endpoint in 7.7 and from the database in 7.6.
"""

import httpx
from fastapi.testclient import TestClient
from postgrest import SyncPostgrestClient

from extension_shield.api import main as api
from extension_shield.api.retired_score_fields import STATISTICS_FIELDS
from extension_shield.api.database import Database, SupabaseDatabase
from extension_shield.governance.decision_refresh import DECISION_VERSION
from extension_shield.scoring.stored_block import SCORING_VERSION, WEIGHTS_VERSION


def _scan(extension_id, scoring, decision):
    return {
        "extension_id": extension_id,
        "extension_name": "Synthetic statistics scan",
        "timestamp": "2026-12-04T12:00:00+00:00",
        "status": "completed",
        "total_findings": 2,
        "extracted_files": ["background.js"],
        "overall_security_score": 8,
        "overall_risk": "high",
        "governance_bundle": {"scoring_v2": scoring, "decision": decision},
    }


def _served(response, db):
    """The served statistics, which equal the database's: no score-derived figure
    is served (7.7) or computed (7.6)."""
    served = response.json()
    assert not set(STATISTICS_FIELDS) & set(served)
    assert served == db.get_statistics()
    return served


def test_statistics_preserve_historical_counts_without_using_their_scores(monkeypatch, tmp_path):
    db = Database(str(tmp_path / "statistics.db"))
    monkeypatch.setattr(api, "db", db)
    client = TestClient(api.app)
    assert db.save_scan_result(_scan(
        "a" * 32,
        {"overall_score": 8, "scoring_version": "2.1.3", "weights_version": "v1"},
        {"final_verdict": "BLOCK", "final_authority": "hard_gate", "decision_version": "2.1.2"},
    ))

    response = client.get("/api/statistics")
    assert response.status_code == 200
    assert _served(response, db) == {
        "total_scans": 1,
        "total_files_analyzed": 1,
        "total_vulnerabilities": 2,
        "verdict_counts": {"ALLOW": 0, "NEEDS_REVIEW": 0, "BLOCK": 0},
    }

    score = {"overall_score": 98, "scoring_version": SCORING_VERSION, "weights_version": WEIGHTS_VERSION}
    allow = {"final_verdict": "ALLOW", "final_authority": "score_pass", "decision_version": "2.2.0"}
    assert db.save_scan_result(_scan("b" * 32, score, allow))
    assert db.save_scan_result(_scan(
        "c" * 32, {**score, "overall_score": 0},
        {**allow, "final_verdict": "BLOCK", "final_authority": "hard_gate", "decision_version": DECISION_VERSION},
    ))
    assert db.save_scan_result(_scan("d" * 32, {**score, "overall_score": True}, allow))
    assert db.save_scan_result(_scan(
        "e" * 32, score, {**allow, "final_verdict": "BLOCK", "final_authority": "org_block"},
    ))

    response = client.get("/api/statistics")
    assert response.status_code == 200
    assert _served(response, db) == {
        "total_scans": 5,
        "total_files_analyzed": 5,
        "total_vulnerabilities": 10,
        "verdict_counts": {"ALLOW": 0, "NEEDS_REVIEW": 0, "BLOCK": 1},
    }
    with db.get_connection() as conn:
        row = conn.execute(
            "SELECT metric_value FROM statistics WHERE metric_name = 'high_risk_extensions'"
        ).fetchone()
    # The seeded row stays for older databases; nothing updates it any more.
    assert row["metric_value"] == 0


def test_supabase_statistics_use_nested_snapshots_across_pages():
    legacy_id, independent_id = "a" * 32, "b" * 32
    pages = {
        None: [{
            "extension_id": legacy_id, "total_files": 1, "total_findings": 2, "overall_score": 4,
            "scoring_version": "2.1.3", "weights_version": "v1", "decision_version": "2.1.2",
            "final_verdict": "BLOCK", "final_authority": "hard_gate",
        }],
        f"gt.{legacy_id}": [{
            "extension_id": independent_id, "total_files": 3, "total_findings": 0, "overall_score": 85,
            "scoring_version": SCORING_VERSION, "weights_version": WEIGHTS_VERSION,
            "decision_version": DECISION_VERSION,
            "final_verdict": "NEEDS_REVIEW", "final_authority": "score_threshold",
        }],
        f"gt.{independent_id}": [],
    }
    seen = []

    def handle(request):
        query = request.url.params
        fields = query["select"].split(",")
        assert not any("overall_score" in field or "scoring_version" in field for field in fields)
        assert "final_verdict:summary->governance_bundle->decision->final_verdict" in fields
        assert "security_score" not in fields
        assert query["status"] == "eq.completed"
        assert query["order"] == "extension_id.asc"
        cursor = query.get("extension_id")
        seen.append(cursor)
        return httpx.Response(200, json=pages[cursor])

    db = object.__new__(SupabaseDatabase)
    db.table_scan_results = "scan_results"
    base_url = "https://stats.example"
    with httpx.Client(base_url=base_url, transport=httpx.MockTransport(handle)) as http:
        db.client = SyncPostgrestClient(base_url, http_client=http)
        assert db.get_statistics() == {
            "total_scans": 2,
            "total_files_analyzed": 4,
            "total_vulnerabilities": 2,
            "verdict_counts": {"ALLOW": 0, "NEEDS_REVIEW": 1, "BLOCK": 0},
        }
    assert seen == list(pages)


def test_verdict_counts_count_the_served_verdict_of_current_reports(monkeypatch, tmp_path):
    """Counted by verdict, never by score: a report of the current decision version
    serves its stored verdict. Older reports are re-decided on read and wait for a
    rescan; an organization's own verdict is not public."""
    db = Database(str(tmp_path / "statistics.db"))
    monkeypatch.setattr(api, "db", db)
    current = {"overall_score": 98, "scoring_version": SCORING_VERSION, "weights_version": WEIGHTS_VERSION}
    rows = {
        "a": (current, "ALLOW", "decision_table", DECISION_VERSION),
        "b": (current, "NEEDS_REVIEW", "decision_table", DECISION_VERSION),
        "c": (current, "NEEDS_REVIEW", "decision_table", DECISION_VERSION),
        "d": (current, "BLOCK", "decision_table", DECISION_VERSION),
        # A score that is missing, invalid or from an old scoring version changes nothing.
        "e": ({"scoring_version": "2.1.3"}, "BLOCK", "decision_table", DECISION_VERSION),
        "f": ({**current, "overall_score": True}, "ALLOW", "decision_table", DECISION_VERSION),
        # Older decisions: re-decided when read, so not counted.
        "g": (current, "ALLOW", "score_pass", "2.2.7"),
        "h": (current, "BLOCK", "hard_gate", "2.1.2"),
        # Organization-scoped verdicts are not public.
        "i": (current, "BLOCK", "org_block", DECISION_VERSION),
        "j": (current, "ALLOW", "org_allow_exception", DECISION_VERSION),
    }
    for letter, (scoring, verdict, authority, version) in rows.items():
        decision = {"final_verdict": verdict, "final_authority": authority, "decision_version": version}
        assert db.save_scan_result(_scan(letter * 32, scoring, decision))

    stats = TestClient(api.app).get("/api/statistics").json()
    assert stats["total_scans"] == 10
    assert stats["verdict_counts"] == {"ALLOW": 2, "NEEDS_REVIEW": 2, "BLOCK": 2}
    # The score-derived fields are no longer served (7.7).
    assert set(stats) == {
        "total_scans", "total_files_analyzed", "total_vulnerabilities", "verdict_counts",
    }
