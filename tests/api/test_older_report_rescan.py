"""A person can ask for a new scan of an older report. It counts as one of their scans of
the day, and the older report stays until the new one is saved."""

import asyncio
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient

from extension_shield.api import main
from extension_shield.api.database import Database
from extension_shield.governance.signal_pack import CODE_INVENTORY_VERSION
from extension_shield.workflow.governance_nodes import governance_node
from tests.api.test_older_report_rescan_hold import OLDER, STORE_URL
from tests.api.test_public_decision_isolation import EXTENSION_ID
from tests.api.test_scan_freshness_gate_integration import _analyzed_state

ADDRESS = "203.0.113.7"
VERDICT = {"block": "BLOCK", "review": "NEEDS_REVIEW"}


class _Prod:
    def is_prod(self):
        return True


@pytest.fixture(params=sorted(OLDER))
def kind(request):
    return request.param


@pytest.fixture
def scan(monkeypatch, tmp_path, kind):
    """Production's limits, one older report in the database, and a stand-in for the scan."""
    database = Database(str(tmp_path / "scan.db"))
    report = {**OLDER[kind](), "url": STORE_URL, "timestamp": "2026-12-01T00:00:00+00:00"}
    assert database.save_scan_result(report)
    monkeypatch.setattr(main, "db", database)
    monkeypatch.setattr(main, "RESULTS_DIR", tmp_path)
    monkeypatch.setattr(main, "get_settings", lambda: _Prod())
    monkeypatch.setattr(main, "build_report_view_model_safe", lambda **_kwargs: {})
    for name in (
        "_scan_line", "_running_store_scans", "_failed_refresh_at", "scan_results", "scan_status",
        "scan_source", "scan_user_ids", "deep_scan_usage", "_last_deep_scan_at",
    ):
        monkeypatch.setattr(main, name, {})

    async def complete(state):
        named = {"workflow_id": EXTENSION_ID, "chrome_extension_path": STORE_URL}
        state = {**state, **_analyzed_state("2.0.0", CODE_INVENTORY_VERSION), **named}
        return {**state, **governance_node(state).update}

    pipeline = AsyncMock(side_effect=complete)
    monkeypatch.setattr(main, "build_pipeline", lambda: MagicMock(ainvoke=pipeline))
    if main.limiter is not None:
        main.limiter.reset()
    yield pipeline
    if main.limiter is not None:
        main.limiter.reset()


@pytest.fixture
def client(scan):
    return TestClient(main.app, client=(ADDRESS, 50000))


def _ask(client):
    return client.post("/api/scan/trigger", json={"url": STORE_URL, "refresh_coverage": True})


def _report(client):
    return client.get(f"/api/scan/results/{EXTENSION_ID}").json()


def _used():
    return main._deep_scan_limit_status(f"ip:{ADDRESS}")["used"]


def test_the_new_report_replaces_the_older_one(client, scan, kind):
    before = _report(client)
    assert (before["final_verdict"], before["rescan_needed"]) == (VERDICT[kind], True)

    started = _ask(client)
    assert started.status_code == 200
    assert (started.json()["scan_type"], started.json()["deep_scan_limit"]["used"]) == ("deep_scan", 1)

    after = _report(client)
    assert after["manifest"]["version"] == "2.0.0"
    assert not after.get("rescan_needed")
    scan.assert_awaited_once()


@pytest.mark.parametrize("breaks", [False, True])
def test_a_failed_rescan_keeps_the_older_report(client, scan, kind, breaks):
    before = _report(client)
    scan.side_effect = RuntimeError("the scan broke") if breaks else None
    scan.return_value = {"status": "failed", "error": "The download failed"}

    started = _ask(client).json()
    status = client.get(
        f"/api/scan/status/{EXTENSION_ID}", params={"attempt_id": started["attempt_id"]}
    ).json()
    assert status["status"] == "failed"

    after = _report(client)
    for field in ("status", "final_verdict", "rescan_needed", "timestamp"):
        assert after[field] == before[field], field
    assert (after["status"], after["final_verdict"]) == ("completed", VERDICT[kind])

    again = _ask(client)
    assert (again.status_code, again.json()["detail"]) == (
        409,
        "The previous rescan failed. Try again after the refresh cooldown.",
    )
    assert _used() == 1
    scan.assert_awaited_once()


def test_it_needs_a_scan_that_is_left(client, scan):
    main._consume_deep_scan(f"ip:{ADDRESS}")
    refused = _ask(client)
    assert (refused.status_code, refused.json()["detail"]["error_code"]) == (429, "DAILY_DEEP_SCAN_LIMIT")
    scan.assert_not_awaited()


def test_it_waits_between_two_scans(client, scan, monkeypatch):
    monkeypatch.setattr(main, "_anon_scan_cooldown_remaining", lambda _key: 60)
    refused = _ask(client)
    assert (refused.status_code, refused.json()["detail"]["error_code"]) == (429, "SCAN_COOLDOWN")
    assert _used() == 0
    scan.assert_not_awaited()


def test_a_full_line_refuses_it_before_it_is_counted(client, scan):
    places = main.MAX_CONCURRENT_SCANS + main.MAX_WAITING_SCANS
    now = datetime.now(timezone.utc)
    main._scan_line.update({f"other-{number}": now for number in range(places)})
    assert _ask(client).status_code == 503
    assert _used() == 0
    scan.assert_not_awaited()


def test_asking_again_joins_the_scan_that_runs(client, scan):
    complete, joined = scan.side_effect, []

    async def ask_again(state):
        joined.append(await asyncio.to_thread(_ask, client))
        return await complete(state)

    scan.side_effect = ask_again
    started = _ask(client).json()
    [second] = [response.json() for response in joined]
    assert (second["status"], second["attempt_id"]) == ("running", started["attempt_id"])
    assert _used() == 1
    scan.assert_awaited_once()


def test_reading_it_never_counts_and_never_scans(client, scan):
    for _ in range(3):
        _report(client)
        assert client.post("/api/scan/trigger", json={"url": STORE_URL}).json()["scan_type"] == "lookup"
    assert _used() == 0
    scan.assert_not_awaited()
