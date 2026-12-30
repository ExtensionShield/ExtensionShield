"""A person's request scans an extension again when the store has a newer version than the
saved report. It counts as one of their scans of the day. Reading a report asks nothing."""

import asyncio
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient

from extension_shield.api import main
from extension_shield.api.database import Database
from extension_shield.governance.signal_pack import CODE_INVENTORY_VERSION
from extension_shield.workflow.governance_nodes import governance_node
from tests.api.test_older_report_rescan_hold import OLDER
from tests.api.test_scan_freshness_gate_integration import EXT_ID, STORE_URL, _analyzed_state

ADDRESS = "203.0.113.7"
SCANNED_AT = "2026-12-29T12:00:00+00:00"
EXTENSION = {"X-ES-Client": "extension"}


class _Prod:
    def is_prod(self):
        return True


def _state(version, state=None):
    state = {**(state or {}), **_analyzed_state(version, CODE_INVENTORY_VERSION)}
    return {**state, **governance_node(state).update}


@pytest.fixture
def scan(monkeypatch, tmp_path):
    """Production's limits, a current report of version 1.0.0, and a stand-in for the scan."""
    bundle = _state("1.0.0")["governance_bundle"]
    report = {
        "extension_id": EXT_ID, "extension_name": "Fixture", "url": STORE_URL, "status": "completed",
        "timestamp": SCANNED_AT, "manifest": _state("1.0.0")["manifest_data"],
        "governance_bundle": bundle, "scoring_v2": bundle["scoring_v2"],
    }
    database = Database(str(tmp_path / "scan.db"))
    assert database.save_scan_result(report)
    monkeypatch.setattr(main, "db", database)
    monkeypatch.setattr(main, "RESULTS_DIR", tmp_path)
    monkeypatch.setattr(main, "get_settings", lambda: _Prod())
    monkeypatch.setattr(main, "build_report_view_model_safe", lambda **_kwargs: {})
    monkeypatch.setenv("SCAN_FRESHNESS_CUTOFF", "2026-12-29T01:05:00+00:00")
    for name in (
        "_scan_line", "_running_store_scans", "_failed_refresh_at", "scan_results", "scan_status",
        "scan_source", "scan_user_ids", "deep_scan_usage", "_last_deep_scan_at",
    ):
        monkeypatch.setattr(main, name, {})

    async def complete(state):
        return _state("2.0.0", state)

    pipeline = AsyncMock(side_effect=complete)
    pipeline.report = report
    monkeypatch.setattr(main, "build_pipeline", lambda: MagicMock(ainvoke=pipeline))
    if main.limiter is not None:
        main.limiter.reset()
    yield pipeline
    if main.limiter is not None:
        main.limiter.reset()


@pytest.fixture
def client(scan):
    return TestClient(main.app, client=(ADDRESS, 50000))


@pytest.fixture
def store(monkeypatch):
    """What the store says about a newer version, and what it was asked."""
    has_newer = MagicMock(return_value=True)
    monkeypatch.setattr(main.store_version, "has_newer_version", has_newer)
    return has_newer


def _press(client, **more):
    """The extension sends the address of the store page and its header, nothing else."""
    return client.post("/api/scan/trigger", json={"url": STORE_URL, **more}, headers=EXTENSION)


def _ask_on_the_website(client):
    return client.post("/api/scan/trigger", json={"url": STORE_URL, "refresh_coverage": True})


def _version(client):
    return client.get(f"/api/scan/results/{EXT_ID}").json()["manifest"]["version"]


def _used():
    return main._deep_scan_limit_status(f"ip:{ADDRESS}")["used"]


@pytest.mark.parametrize("ask", [_press, _ask_on_the_website])
def test_a_newer_version_is_scanned_and_counted(client, scan, store, ask):
    assert _version(client) == "1.0.0"
    started = ask(client).json()
    assert (started["scan_type"], started["deep_scan_limit"]["used"]) == ("deep_scan", 1)
    store.assert_called_once_with(EXT_ID, "1.0.0", datetime.fromisoformat(SCANNED_AT))
    assert _version(client) == "2.0.0"
    scan.assert_awaited_once()


@pytest.mark.parametrize("ask", [_press, _ask_on_the_website])
def test_without_a_newer_version_the_saved_report_is_the_answer(client, scan, store, ask):
    store.return_value = False
    assert ask(client).json()["scan_type"] == "lookup"
    assert (_used(), _version(client)) == (0, "1.0.0")
    scan.assert_not_awaited()


def test_reading_a_report_asks_and_scans_nothing(client, scan, store):
    for headers in ({}, EXTENSION):
        assert client.get(f"/api/scan/results/{EXT_ID}", headers=headers).status_code == 200
        assert client.get("/api/limits/deep-scan", headers=headers).status_code == 200
    assert client.post("/api/scan/trigger", json={"url": STORE_URL}).json()["scan_type"] == "lookup"
    store.assert_not_called()
    scan.assert_not_awaited()


def test_a_version_from_the_caller_is_ignored(client, store):
    _press(client, version="9.9.9", manifest={"version": "0.1"})
    store.assert_called_once_with(EXT_ID, "1.0.0", datetime.fromisoformat(SCANNED_AT))


def test_an_older_report_is_scanned_again_without_asking_the_store(client, scan, store):
    older = {**OLDER["block"](), "extension_id": EXT_ID, "url": STORE_URL, "timestamp": SCANNED_AT}
    assert main.db.save_scan_result(older)
    started = _press(client).json()
    assert (started["scan_type"], started["deep_scan_limit"]["used"]) == ("deep_scan", 1)
    assert _version(client) == "2.0.0"
    store.assert_not_called()


def test_a_private_report_starts_nothing(client, scan, store):
    assert main.db.save_scan_result({**scan.report, "visibility": "private"})
    assert _press(client).json()["scan_type"] == "lookup"
    store.assert_not_called()
    scan.assert_not_awaited()


def test_the_limits_hold_for_the_extension(client, scan, store):
    for _ in range(3):
        main._consume_deep_scan(f"ip:{ADDRESS}", True)
    refused = _press(client)
    assert (refused.status_code, refused.json()["detail"]["error_code"]) == (429, "DAILY_DEEP_SCAN_LIMIT")
    scan.assert_not_awaited()


def test_a_full_line_refuses_before_it_counts(client, scan, store):
    places = main.MAX_CONCURRENT_SCANS + main.MAX_WAITING_SCANS
    now = datetime.now(timezone.utc)
    main._scan_line.update({f"other-{number}": now for number in range(places)})
    assert _press(client).status_code == 503
    assert _used() == 0
    scan.assert_not_awaited()


def test_a_failed_rescan_keeps_the_report_and_the_next_press_waits(client, scan, store):
    scan.side_effect, scan.return_value = None, {"status": "failed", "error": "The download failed"}
    assert _press(client).json()["scan_type"] == "deep_scan"
    assert _version(client) == "1.0.0"
    assert _press(client).json()["scan_type"] == "lookup"
    assert _used() == 1
    store.assert_called_once()
    scan.assert_awaited_once()


def test_a_press_right_after_a_failed_rescan_shows_the_older_report(client, scan, store):
    older = {**OLDER["block"](), "extension_id": EXT_ID, "url": STORE_URL, "timestamp": SCANNED_AT}
    assert main.db.save_scan_result(older)
    scan.side_effect, scan.return_value = None, {"status": "failed", "error": "The download failed"}
    assert _press(client).json()["scan_type"] == "deep_scan"
    again = _press(client)
    assert (again.status_code, again.json()["scan_type"]) == (200, "lookup")
    assert _used() == 1
    scan.assert_awaited_once()


def test_an_older_package_than_the_store_names_costs_one_scan_a_day(client, scan, monkeypatch):
    clock = SimpleNamespace(ahead=timedelta())
    clock.now = lambda zone: datetime.now(zone) + clock.ahead
    monkeypatch.setattr(main.store_version, "datetime", clock)
    monkeypatch.setattr(main.store_version, "_kept", {})
    monkeypatch.setattr(main.store_version, "_ask_the_store", MagicMock(return_value="2.0.0"))
    scan.side_effect = lambda state: _state("1.0.0", state)

    def press_after(**time):
        clock.ahead += timedelta(**time)
        main._last_deep_scan_at.clear()
        return _press(client).json()["scan_type"], _used(), _version(client)

    assert press_after() == ("deep_scan", 1, "1.0.0")
    assert press_after(minutes=30) == ("lookup", 1, "1.0.0")
    assert press_after(minutes=35) == ("lookup", 1, "1.0.0")
    assert press_after(hours=12) == ("lookup", 1, "1.0.0")
    scan.side_effect = lambda state: _state("2.0.0", state)
    assert press_after(hours=12) == ("deep_scan", 2, "2.0.0")
    assert press_after(hours=2) == ("lookup", 2, "2.0.0")
    assert main.store_version._ask_the_store.call_count == 5


@pytest.mark.parametrize("change", [{"timestamp": "2026-12-28T00:00:00+00:00"}, {"status": "failed"}])
def test_the_servers_own_refresh_stays_free(client, scan, store, change):
    assert main.db.save_scan_result({**scan.report, **change})
    started = _press(client).json()
    assert (started["scan_type"], started["deep_scan_limit"]["used"]) == ("deep_scan", 0)
    store.assert_not_called()


def test_a_press_joins_the_scan_that_runs(client, scan, store):
    # The scan that runs is the last one of the day.
    for _ in range(2):
        main._consume_deep_scan(f"ip:{ADDRESS}", True)
    main._last_deep_scan_at.clear()
    complete, joined = scan.side_effect, []

    async def press_again(state):
        joined.append(await asyncio.to_thread(_press, client))
        return await complete(state)

    scan.side_effect = press_again
    started = _press(client).json()
    [second] = [response.json() for response in joined]
    assert (second["status"], second["attempt_id"]) == ("running", started["attempt_id"])
    assert _used() == 3
    scan.assert_awaited_once()


def test_the_extension_learns_that_it_can_offer_a_rescan(client):
    assert client.get("/api/limits/deep-scan", headers=EXTENSION).json()["rescans"] is True
