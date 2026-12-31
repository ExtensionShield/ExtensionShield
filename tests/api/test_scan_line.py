"""Only so many scans may wait for their turn. After that a new scan is refused before it
is counted, and saved reports stay readable."""

from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from extension_shield.api import main
from extension_shield.api.database import Database
from extension_shield.core import intake

ADDRESS = "203.0.113.7"
EXTENSION_ID = "a" * 32
STORE_URL = f"https://chromewebstore.google.com/detail/x/{EXTENSION_ID}"
PLACES = main.MAX_CONCURRENT_SCANS + main.MAX_WAITING_SCANS


class _Prod:
    upload_max_bytes = 1024

    def is_prod(self):
        return True


@pytest.fixture
def workflow(monkeypatch, tmp_path):
    """Production's limits, an empty database, and a scan that ends at once."""
    monkeypatch.setattr(main, "get_settings", lambda: _Prod())
    monkeypatch.setattr(main, "db", Database(str(tmp_path / "scan.db")))
    monkeypatch.setattr(main, "RESULTS_DIR", tmp_path)
    monkeypatch.setattr(main, "_get_current_user_id", lambda _request: "user-1")
    monkeypatch.setenv("SCAN_FRESHNESS_CUTOFF", "2026-07-08T00:00:00+00:00")
    for name in (
        "_scan_line", "_running_store_scans", "_failed_refresh_at", "scan_results", "scan_status",
        "scan_source", "scan_user_ids", "deep_scan_usage", "_last_deep_scan_at",
    ):
        monkeypatch.setattr(main, name, {})
    monkeypatch.setattr(intake, "_received", type(intake._received)())
    scan = AsyncMock(return_value=None)
    monkeypatch.setattr(main, "run_analysis_workflow", scan)
    if main.limiter is not None:
        main.limiter.reset()
    yield scan
    if main.limiter is not None:
        main.limiter.reset()


@pytest.fixture
def client(workflow):
    return TestClient(main.app, client=(ADDRESS, 50000))


def _fill_the_line(places=PLACES, age=timedelta(0)):
    accepted = datetime.now(timezone.utc) - age
    main._scan_line.update({f"other-{number}": accepted for number in range(places)})


def _trigger(client, **flags):
    return client.post("/api/scan/trigger", json={"url": STORE_URL, **flags})


def _upload(client):
    return client.post(
        "/api/scan/upload",
        files={"file": ("build.zip", b"PK\x03\x04", "application/zip")},
        headers={"Authorization": "Bearer token"},
    )


@pytest.mark.parametrize("ask", [_trigger, _upload])
def test_a_full_line_refuses_a_new_scan_before_it_is_counted(client, workflow, ask):
    _fill_the_line()
    refused = ask(client)
    assert (refused.status_code, refused.json()["detail"]) == (
        503,
        "Too many scans are waiting right now. Please try again in a few minutes.",
    )
    assert (main.deep_scan_usage, main._last_deep_scan_at, intake._received) == ({}, {}, {})
    assert main.db.scan_attempts.get_running(EXTENSION_ID) is None
    workflow.assert_not_awaited()

    del main._scan_line["other-0"]
    assert ask(client).status_code == 200
    workflow.assert_awaited_once()


@pytest.mark.parametrize("ask", [_trigger, _upload])
@pytest.mark.parametrize("fails", [False, True])
def test_a_scan_is_in_the_line_until_it_ends(client, workflow, ask, fails):
    line = []

    async def scan(_url, extension_id, **_attempt):
        line.append((extension_id, list(main._scan_line)))
        if fails:
            raise RuntimeError("the scan broke")

    workflow.side_effect = scan
    if fails:
        with pytest.raises(RuntimeError):
            ask(client)
    else:
        assert ask(client).status_code == 200
    [(extension_id, during)] = line
    assert during == [extension_id]
    assert main._scan_line == {}


def test_a_scan_that_never_began_does_not_keep_its_place(client):
    _fill_the_line(age=timedelta(minutes=31))
    assert _trigger(client).status_code == 200
    assert main._scan_line == {}


def test_a_visitor_without_a_scan_left_is_told_so_first(client):
    assert _trigger(client).status_code == 200
    _fill_the_line()
    refused = client.post("/api/scan/trigger", json={"url": STORE_URL.replace("a" * 32, "b" * 32)})
    assert refused.json()["detail"]["error_code"] == "DAILY_DEEP_SCAN_LIMIT"


def _save(monkeypatch, *, not_served=False, **fields):
    report = {"extension_id": EXTENSION_ID, "status": "completed", "timestamp": "2026-07-01T00:00:00+00:00"}
    main.scan_results[EXTENSION_ID] = {**report, **fields}
    monkeypatch.setattr(main, "_rescan_state", lambda _report: (not_served, False))


def test_a_saved_report_is_served_and_its_refresh_waits(client, workflow, monkeypatch):
    _save(monkeypatch)
    _fill_the_line()
    assert _trigger(client).json()["scan_type"] == "lookup"
    workflow.assert_not_awaited()

    main._scan_line.clear()
    assert _trigger(client).json()["scan_type"] == "deep_scan"


@pytest.mark.parametrize("report", [{"status": "failed"}, {"not_served": True}])
def test_a_report_that_cannot_be_shown_is_not_served_instead(client, workflow, monkeypatch, report):
    _save(monkeypatch, **report)
    _fill_the_line()
    assert _trigger(client).status_code == 503
    workflow.assert_not_awaited()
