"""Endpoint-level guards for the recent-list self-heal and the Safe forced rescan.

These exercise the wiring that unit tests of the helpers cannot:
  * GET /api/recent must self-heal a stale governance verdict on the emitted row.
  * POST /api/scan/trigger must deep-rescan a cached scan that predates the
    freshness cutoff, including rows with no scoring version, and must serve
    a post-cutoff row even when its scoring version is older.
  * A cutoff staleness rescan is system-initiated: it must not consume the
    user's daily deep-scan credit.
  * A failed rescan must not overwrite a previously-good cached report.
"""

import copy
import importlib
import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from extension_shield.core.chromestats_downloader import ChromeStatsDownloader

main = importlib.import_module("extension_shield.api.main")
from extension_shield.scoring.engine import ScoringEngine

EXT_ID = "a" * 32
STORE_URL = f"https://chromewebstore.google.com/detail/test/{EXT_ID}"
CUTOFF = "2026-07-08T00:00:00+00:00"
PRE_CUTOFF = "2026-07-01T00:00:00+00:00"
POST_CUTOFF = "2026-07-20T00:00:00+00:00"


@pytest.fixture
def client():
    if main.limiter is not None:
        main.limiter.reset()
    yield TestClient(main.app)
    if main.limiter is not None:
        main.limiter.reset()


@pytest.fixture(autouse=True)
def _pin_cutoff(monkeypatch):
    monkeypatch.setenv("SCAN_FRESHNESS_CUTOFF", CUTOFF)


@pytest.fixture(autouse=True)
def _clean_caches():
    for d in (main.scan_results, main.scan_status, main._failed_refresh_at):
        d.pop(EXT_ID, None)
    yield
    for d in (main.scan_results, main.scan_status, main._failed_refresh_at):
        d.pop(EXT_ID, None)


def _dataflow_bundle(stale_final="BLOCK", decision_version=None):
    """A real, recomputable bundle: DATAFLOW_TRACE + no declared categories recomputes
    a stale BLOCK to NEEDS_REVIEW under the current rulepacks (see the sibling
    test_governance_decision_selfheal scenario)."""
    decision = {"final_verdict": stale_final, "final_authority": "stale", "final_reasons": []}
    if decision_version is not None:
        decision["decision_version"] = decision_version
    return {
        "signals": {"signals": [{"type": "DATAFLOW_TRACE"}]},
        "store_listing": {
            "extraction": {"status": "ok"},
            "declared_third_parties": [],
            "declared_data_categories": [],
        },
        "facts": {},
        "context": {"rulepacks": ["CWS_LIMITED_USE", "ENTERPRISE_GOV_BASELINE"]},
        "scoring_v2": {
            "overall_score": 90,
            "security_score": 90,
            "privacy_score": 90,
            "governance_score": 90,
            "overall_confidence": 0.85,
            "decision": "ALLOW",
            "gate_results": [],
            "scoring_version": "2.0.0",
            "coverage_cap_applied": False,
            "security_layer": {"score": 90, "factors": []},
            "privacy_layer": {"score": 90, "factors": []},
            "governance_layer": {"score": 90, "factors": []},
        },
        "decision": decision,
    }


# --------------------------------------------------------------------------- #
# GET /api/recent self-heal
# --------------------------------------------------------------------------- #


def test_recent_endpoint_selfheals_stale_verdict(client):
    bundle = _dataflow_bundle(stale_final="BLOCK")  # no decision_version -> stale
    row = {
        "extension_id": EXT_ID,
        "extension_name": "Dataflow Ext",
        "governance_bundle": bundle,  # DB lifts summary.governance_bundle here
        "summary": {"governance_bundle": bundle},
        "scoring_v2": bundle["scoring_v2"],
    }
    with patch.object(main.db, "get_recent_scans", return_value=[copy.deepcopy(row)]):
        r = client.get("/api/recent?limit=5")
    assert r.status_code == 200
    emitted = r.json()["recent"][0]
    # Saved without its signal pack and no validated block gate: the stale stored
    # BLOCK is not served; the report shows review and needs a rescan.
    assert emitted["final_verdict"] == "NEEDS_REVIEW"
    assert emitted["governance_verdict"] == "NEEDS_REVIEW"
    assert emitted["governance_bundle"]["decision"]["final_verdict"] == "NEEDS_REVIEW"
    assert emitted["final_reasons"][0].startswith("Rescan needed")


# --------------------------------------------------------------------------- #
# POST /api/scan/trigger freshness gate
# --------------------------------------------------------------------------- #


def _seed_cached(timestamp, scoring_version):
    sv2 = {"scoring_version": scoring_version} if scoring_version is not None else {}
    main.scan_results[EXT_ID] = {
        "extension_id": EXT_ID,
        "url": STORE_URL,
        "status": "completed",
        "timestamp": timestamp,
        "manifest": {"version": "1.0.0"},
        "scoring_v2": sv2,
    }


def _not_held():
    """A pre-cutoff report that is not an older report on hold (for example one the
    decision table decides). Older reports on hold: test_older_report_rescan_hold."""
    return patch.object(main, "_rescan_state", return_value=(False, False))


def test_a_precutoff_row_is_an_older_report_on_hold(client):
    _seed_cached(PRE_CUTOFF, ScoringEngine.VERSION)
    assert main._rescan_state(main.scan_results[EXT_ID]) == (False, True)
    with patch.object(main, "run_analysis_workflow", AsyncMock()) as rw:
        r = client.post("/api/scan/trigger", json={"url": STORE_URL})
    assert r.json()["already_scanned"] is True
    rw.assert_not_called()


def test_trigger_rescans_precutoff_cached_row_without_consuming_credit(client):
    _seed_cached(PRE_CUTOFF, ScoringEngine.VERSION)
    consume = MagicMock()
    with (
        _not_held(),
        patch.object(main, "run_analysis_workflow", AsyncMock()),
        patch.object(main, "_consume_deep_scan", consume),
    ):
        r = client.post("/api/scan/trigger", json={"url": STORE_URL})
    assert r.status_code == 200
    body = r.json()
    # A rescan was started (NOT an instant cached lookup) — this is the gate contract.
    assert body["already_scanned"] is False
    assert body["scan_type"] == "deep_scan"
    # System-initiated staleness refresh must not spend the user's daily credit.
    consume.assert_not_called()


def test_trigger_rescans_none_version_precutoff_row(client):
    _seed_cached(PRE_CUTOFF, None)
    with (
        _not_held(),
        patch.object(main, "run_analysis_workflow", AsyncMock()),
        patch.object(main, "_consume_deep_scan", MagicMock()),
    ):
        r = client.post("/api/scan/trigger", json={"url": STORE_URL})
    assert r.status_code == 200
    assert r.json()["already_scanned"] is False


def test_failed_refresh_cooldown_suppresses_repeat_rescan(client):
    # A recently-failed staleness refresh of a still-pre-cutoff row must NOT rescan
    # again on the next lookup — serve the preserved cached report instead.
    _seed_cached(PRE_CUTOFF, ScoringEngine.VERSION)
    main._note_failed_refresh(EXT_ID)
    with patch.object(main, "run_analysis_workflow", AsyncMock()) as rw:
        r = client.post("/api/scan/trigger", json={"url": STORE_URL})
    assert r.status_code == 200
    body = r.json()
    assert body["already_scanned"] is True
    assert body["scan_type"] == "lookup"
    rw.assert_not_called()


def test_persist_scan_failure_records_cooldown_when_preserving():
    failed = {"extension_id": EXT_ID, "status": "failed"}
    good_row = {"extension_id": EXT_ID, "status": "completed"}
    with (
        patch.object(main.db, "get_scan_result", return_value=good_row),
        patch.object(main.db, "save_scan_result", MagicMock()),
    ):
        main._persist_scan_failure(EXT_ID, failed)
    assert main._in_failed_refresh_cooldown(EXT_ID) is True


def test_trigger_serves_a_postcutoff_row_saved_without_its_pack(client):
    """An older report is served from cache; its rescan is on hold."""
    _seed_cached(POST_CUTOFF, ScoringEngine.VERSION)
    consume = MagicMock()
    with (
        patch.object(main, "run_analysis_workflow", AsyncMock()),
        patch.object(main, "_consume_deep_scan", consume),
    ):
        r = client.post("/api/scan/trigger", json={"url": STORE_URL})
    assert r.status_code == 200
    body = r.json()
    assert body["already_scanned"] is True
    assert body["scan_type"] == "lookup"
    consume.assert_not_called()


@pytest.mark.parametrize("version", [ScoringEngine.VERSION, "2.1.3", None])
@pytest.mark.parametrize("cache", ["memory", "file"])
def test_trigger_serves_postcutoff_cached_row_instantly(client, version, cache, monkeypatch, tmp_path):
    from tests.api.stored_scan import stored_scan
    from tests.scoring.test_shadow_models import _pack

    row = stored_scan(monkeypatch, _pack(), extension_id=EXT_ID)
    row.update(url=STORE_URL, timestamp=POST_CUTOFF)
    if version is None:
        row["scoring_v2"].pop("scoring_version", None)
    else:
        row["scoring_v2"]["scoring_version"] = version
    main.scan_results[EXT_ID] = row
    monkeypatch.setenv("CHROMESTATS_API_KEY", "synthetic-offline-key")
    if cache == "file":
        payload = main.scan_results.pop(EXT_ID)
        (tmp_path / f"{EXT_ID}_results.json").write_text(json.dumps(payload))
        monkeypatch.setattr(main, "RESULTS_DIR", tmp_path)
        monkeypatch.setattr(main.db, "get_scan_result", lambda _: None)
    with (
        patch.object(ChromeStatsDownloader, "_get_extension_details", return_value={"version": "2.0.0"}) as live,
        patch.object(main, "run_analysis_workflow", AsyncMock()) as rw,
    ):
        r = client.post("/api/scan/trigger", json={"url": STORE_URL})
    assert r.status_code == 200
    body = r.json()
    # Fresh cached scan: instant lookup, no rescan queued.
    assert body["already_scanned"] is True
    assert body["scan_type"] == "lookup"
    rw.assert_not_called()
    live.assert_not_called()


# --------------------------------------------------------------------------- #
# Non-destructive failure guard
# --------------------------------------------------------------------------- #


def test_persist_scan_failure_preserves_prior_good_result():
    failed = {"extension_id": EXT_ID, "status": "failed", "overall_security_score": 0}
    good_row = {"extension_id": EXT_ID, "status": "completed", "security_score": 80}
    save = MagicMock()
    with (
        patch.object(main.db, "get_scan_result", return_value=good_row),
        patch.object(main.db, "save_scan_result", save),
    ):
        main._persist_scan_failure(EXT_ID, failed)
    # The good result must NOT be overwritten with the failed placeholder...
    save.assert_not_called()
    assert main.scan_results.get(EXT_ID) != failed
    # ...and the status stays completed so users still see the last good report.
    assert main.scan_status.get(EXT_ID) == "completed"


def test_persist_scan_failure_stores_when_no_prior_result():
    failed = {"extension_id": EXT_ID, "status": "failed", "overall_security_score": 0}
    save = MagicMock()
    with (
        patch.object(main.db, "get_scan_result", return_value=None),
        patch.object(main.db, "save_scan_result", save),
    ):
        main._persist_scan_failure(EXT_ID, failed)
    # No prior good result -> the failure is recorded as before.
    save.assert_called_once()
    assert main.scan_results.get(EXT_ID) == failed
    assert main.scan_status.get(EXT_ID) == "failed"
