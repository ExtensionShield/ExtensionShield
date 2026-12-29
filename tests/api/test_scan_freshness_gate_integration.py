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

import asyncio
import copy
import importlib
import json
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from threading import Event
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient
from extension_shield.api.database import Database
from extension_shield.api.scan_attempts import ScanAttemptSchemaMissing
from extension_shield.core.chrome_stats import ChromeStatsClient
from extension_shield.governance.signal_pack import CODE_INVENTORY_VERSION
from extension_shield.workflow.governance_nodes import governance_node

main = importlib.import_module("extension_shield.api.main")
from extension_shield.scoring.stored_block import SCORING_VERSION, WEIGHTS_VERSION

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
def _clean_caches(monkeypatch):
    monkeypatch.setattr(main, "_running_store_scans", {})
    monkeypatch.setattr(main, "deep_scan_usage", {})
    monkeypatch.setattr(main, "_last_deep_scan_at", {})
    monkeypatch.setattr(main, "_attach_store_status", lambda _payload: None)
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
    _seed_cached(PRE_CUTOFF, SCORING_VERSION)
    assert main._rescan_state(main.scan_results[EXT_ID]) == (False, True)
    with patch.object(main, "run_analysis_workflow", AsyncMock()) as rw:
        r = client.post("/api/scan/trigger", json={"url": STORE_URL})
    assert r.json()["already_scanned"] is True
    rw.assert_not_called()


def _analyzed_state(version, inventory_version):
    return {
        "workflow_id": EXT_ID,
        "chrome_extension_path": STORE_URL,
        "status": "completed",
        "manifest_data": {
            "name": "Rescan fixture",
            "version": version,
            "manifest_version": 3,
            "background": {"service_worker": "background.js"},
        },
        "analysis_results": {
            "javascript_analysis": {
                "sast_findings": {"background.js": []},
                "coverage": {
                    "state": "complete",
                    "inventory_version": inventory_version,
                    "code_files": 1,
                    "unanalyzed_files": 0,
                },
            },
        },
    }


def _seed_outdated_coverage(inventory_version=CODE_INVENTORY_VERSION - 1):
    state = _analyzed_state("1.0.0", inventory_version)
    bundle = governance_node(state).update["governance_bundle"]
    report = {
        "extension_id": EXT_ID,
        "extension_name": "Rescan fixture",
        "url": STORE_URL,
        "status": "completed",
        "timestamp": POST_CUTOFF,
        "manifest": state["manifest_data"],
        "governance_bundle": bundle,
        "scoring_v2": bundle["scoring_v2"],
    }
    assert main._rescan_state(report) == (False, False)
    main.scan_results[EXT_ID] = report
    return report


@pytest.mark.parametrize("report_saved", [True, False])
def test_outdated_report_rescan_joins_running_attempt_and_lookup_keeps_it_running(
    client, monkeypatch, tmp_path, report_saved
):
    report = _seed_outdated_coverage()
    database = Database(str(tmp_path / "scan.db"))
    assert database.save_scan_result(report)
    if not report_saved:
        monkeypatch.setattr(database, "save_scan_result", lambda _report: False)
    monkeypatch.setattr(main, "db", database)
    monkeypatch.setattr(main, "RESULTS_DIR", tmp_path)
    monkeypatch.setattr(main, "build_report_view_model_safe", lambda **_kwargs: {})
    started = Event()
    release = Event()
    consume = MagicMock(wraps=main._consume_deep_scan)

    async def complete(initial_state):
        started.set()
        assert await asyncio.to_thread(release.wait, 5)
        state = {**initial_state, **_analyzed_state("2.0.0", CODE_INVENTORY_VERSION)}
        return {**state, **governance_node(state).update}

    graph = MagicMock(ainvoke=AsyncMock(side_effect=complete))
    monkeypatch.setattr(main, "build_pipeline", lambda: graph)
    with (
        patch.object(main, "_consume_deep_scan", consume),
        ThreadPoolExecutor(max_workers=1) as pool,
    ):
        request = {"url": STORE_URL, "refresh_coverage": True}
        pending = pool.submit(client.post, "/api/scan/trigger", json=request)
        try:
            assert started.wait(5)
            joined = client.post("/api/scan/trigger", json=request).json()
            attempt_id = joined["attempt_id"]
            assert joined["status"] == "running"
            assert Database(str(database.db_path)).scan_attempts.get(EXT_ID, attempt_id)["status"] == "running"
            status_url = f"/api/scan/status/{EXT_ID}?attempt_id={attempt_id}"
            assert client.get(status_url).json()["status"] == "running"

            lookup = client.post("/api/scan/trigger", json={"url": STORE_URL}).json()
            assert lookup["scan_type"] == "lookup"
            assert client.get(f"/api/scan/status/{EXT_ID}").json()["status"] == "running"
            assert client.get(status_url).json()["status"] == "running"
        finally:
            release.set()

        triggered = pending.result(timeout=5).json()
        assert triggered["scan_type"] == "deep_scan"
        assert triggered["attempt_id"] == attempt_id
        assert triggered["deep_scan_limit"]["used"] == 1
        monkeypatch.setattr(main, "db", Database(str(database.db_path)))
        main.scan_status.pop(EXT_ID, None)
        main.scan_results.pop(EXT_ID, None)
        outcome = "completed" if report_saved else "failed"
        assert client.get(status_url).json()["status"] == outcome
        updated = client.get(f"/api/scan/results/{EXT_ID}").json()
        assert updated["manifest"]["version"] == ("2.0.0" if report_saved else "1.0.0")
        if report_saved:
            assert updated["code_coverage"]["status"] == "complete"
        [record] = database.scan_history.list_scan_records(f"cws:{EXT_ID}")
        assert (record["scan_id"], record["status"]) == (attempt_id, outcome)
        graph.ainvoke.assert_awaited_once()
        consume.assert_called_once()


def test_failed_outdated_rescan_keeps_report_and_records_failed_attempt(
    client, monkeypatch, tmp_path
):
    report = _seed_outdated_coverage()
    database = Database(str(tmp_path / "scan.db"))
    assert database.save_scan_result(report)
    monkeypatch.setattr(main, "db", database)
    graph = MagicMock(
        ainvoke=AsyncMock(return_value={"status": "failed", "error": "Test download failed"})
    )
    monkeypatch.setattr(main, "build_pipeline", lambda: graph)

    request = {"url": STORE_URL, "refresh_coverage": True}
    triggered = client.post("/api/scan/trigger", json=request)
    assert triggered.status_code == 200
    attempt_id = triggered.json()["attempt_id"]
    monkeypatch.setattr(main, "db", Database(str(database.db_path)))
    main.scan_status.pop(EXT_ID, None)
    status = client.get(f"/api/scan/status/{EXT_ID}", params={"attempt_id": attempt_id}).json()
    assert status["status"] == "failed"
    assert status["error"] == "The scan failed. Please try again."
    assert status["scanned"] is False

    preserved = client.get(f"/api/scan/results/{EXT_ID}").json()
    assert preserved["status"] == "completed"
    assert preserved["timestamp"] == POST_CUTOFF
    [record] = database.scan_history.list_scan_records(f"cws:{EXT_ID}")
    assert record["scan_id"] == attempt_id
    assert record["status"] == "failed"
    assert record["pointer_outcome"] == "not_completed"
    assert client.post("/api/scan/trigger", json=request).status_code == 409
    graph.ainvoke.assert_awaited_once()


def test_interrupted_attempt_survives_restart_and_can_be_replaced(client, monkeypatch, tmp_path):
    database = Database(str(tmp_path / "scan.db"))
    database.scan_attempts.claim(EXT_ID, "interrupted")
    with database.get_connection() as conn:
        conn.execute("UPDATE scan_attempts SET lease_expires_at = '2000-01-01T00:00:00+00:00'")
    restarted = Database(str(database.db_path))
    monkeypatch.setattr(main, "db", restarted)
    status_url = f"/api/scan/status/{EXT_ID}?attempt_id=interrupted"
    status = client.get(status_url).json()
    assert status["status"] == "failed"
    assert "interrupted" in status["error"]
    assert restarted.scan_attempts.claim(EXT_ID, "replacement") == "replacement"
    restarted.scan_attempts.finish("interrupted", None)
    assert client.get(status_url).json() == status
    assert client.get(f"/api/scan/status/{EXT_ID}?attempt_id=replacement").json()["status"] == "running"


@pytest.mark.parametrize("cooldown", [0, 10])
def test_outdated_report_rescan_obeys_normal_limits(client, monkeypatch, tmp_path, cooldown):
    _seed_outdated_coverage()
    main.scan_results[EXT_ID]["timestamp"] = PRE_CUTOFF
    database = Database(str(tmp_path / "scan.db"))
    monkeypatch.setattr(main, "db", database)
    prod = replace(main.get_settings(), env="prod")
    assert prod.is_prod()
    monkeypatch.setattr(main, "get_settings", lambda: prod)
    monkeypatch.setattr(main, "_anon_scan_cooldown_remaining", lambda _key: cooldown)
    key = "ip:fixture"
    monkeypatch.setattr(main, "_get_rate_limit_key", lambda _request: key)
    if not cooldown:
        main._consume_deep_scan(key)

    response = client.post("/api/scan/trigger", json={"url": STORE_URL, "refresh_coverage": True})
    assert response.status_code == 429
    assert response.json()["detail"]["error_code"] == (
        "SCAN_COOLDOWN" if cooldown else "DAILY_DEEP_SCAN_LIMIT"
    )
    assert main._deep_scan_limit_status(key)["used"] == (0 if cooldown else 1)
    assert database.scan_attempts.get_running(EXT_ID) is None


def test_unmigrated_attempt_storage_leaves_normal_scans_available(client, monkeypatch, tmp_path):
    _seed_outdated_coverage()
    database = Database(str(tmp_path / "scan.db"))

    def missing_schema(*_args):
        raise ScanAttemptSchemaMissing

    monkeypatch.setattr(database.scan_attempts, "claim", missing_schema)
    monkeypatch.setattr(main, "db", database)
    monkeypatch.setattr(main, "RESULTS_DIR", tmp_path)
    workflow = AsyncMock(return_value=None)
    monkeypatch.setattr(main, "run_analysis_workflow", workflow)

    rescan = client.post("/api/scan/trigger", json={"url": STORE_URL, "refresh_coverage": True})
    assert rescan.status_code == 503
    assert main.deep_scan_usage == {}
    workflow.assert_not_awaited()

    main.scan_results.pop(EXT_ID)
    normal = client.post("/api/scan/trigger", json={"url": STORE_URL})
    assert normal.status_code == 200
    assert normal.json()["scan_type"] == "deep_scan"
    assert normal.json()["attempt_id"] is None
    workflow.assert_awaited_once_with(STORE_URL, EXT_ID)


def test_coverage_rescan_does_not_force_a_current_report(client):
    _seed_outdated_coverage(CODE_INVENTORY_VERSION)
    with (
        patch.object(main, "run_analysis_workflow", AsyncMock()) as workflow,
        patch.object(main.db, "touch_scan_result"),
    ):
        res = client.post("/api/scan/trigger", json={"url": STORE_URL, "refresh_coverage": True})
    assert res.status_code == 200
    assert res.json()["scan_type"] == "lookup"
    workflow.assert_not_called()


def test_trigger_rescans_precutoff_cached_row_without_consuming_credit(client):
    _seed_cached(PRE_CUTOFF, SCORING_VERSION)
    consume = MagicMock()
    with (
        _not_held(),
        patch.object(main, "run_analysis_workflow", AsyncMock(return_value=None)),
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
        patch.object(main, "run_analysis_workflow", AsyncMock(return_value=None)),
        patch.object(main, "_consume_deep_scan", MagicMock()),
    ):
        r = client.post("/api/scan/trigger", json={"url": STORE_URL})
    assert r.status_code == 200
    assert r.json()["already_scanned"] is False


def test_failed_refresh_cooldown_suppresses_repeat_rescan(client):
    # A recently-failed staleness refresh of a still-pre-cutoff row must NOT rescan
    # again on the next lookup — serve the preserved cached report instead.
    _seed_cached(PRE_CUTOFF, SCORING_VERSION)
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
    _seed_cached(POST_CUTOFF, SCORING_VERSION)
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


@pytest.mark.parametrize("version", [SCORING_VERSION, "2.1.3", None])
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
        patch.object(ChromeStatsClient, "details", return_value={"version": "2.0.0"}) as live,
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
