"""The daily scan limits: one scan on the website, three in the browser extension and
three with an account. All requests from one address share one count."""

from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock

import pytest
from fastapi.testclient import TestClient

from extension_shield.api import main
from extension_shield.api.database import Database

ADDRESS = "203.0.113.7"
KEY = f"ip:{ADDRESS}"
WEBSITE, EXTENSION = {}, {"X-ES-Client": "extension"}


class _Prod:
    def is_prod(self):
        return True


@pytest.fixture
def scans(monkeypatch, tmp_path):
    """Production's limits without the wait between two scans, an empty database, and a
    scan that ends at once."""
    monkeypatch.setattr(main, "get_settings", lambda: _Prod())
    monkeypatch.setattr(main, "db", Database(str(tmp_path / "scan.db")))
    monkeypatch.setattr(main, "RESULTS_DIR", tmp_path)
    for name in ("deep_scan_usage", "_last_deep_scan_at", "_running_store_scans", "scan_results", "scan_status"):
        monkeypatch.setattr(main, name, {})
    monkeypatch.setattr(main, "ANONYMOUS_SCAN_COOLDOWN_SECONDS", 0)
    workflow = AsyncMock(return_value=None)
    monkeypatch.setattr(main, "run_analysis_workflow", workflow)
    if main.limiter is not None:
        main.limiter.reset()
    yield workflow
    if main.limiter is not None:
        main.limiter.reset()


@pytest.fixture
def client(scans):
    return TestClient(main.app, client=(ADDRESS, 50000))


def _scan(client, letter, headers):
    """Ask for a scan of an extension that has no saved report."""
    url = f"https://chromewebstore.google.com/detail/x/{letter * 32}"
    return client.post("/api/scan/trigger", json={"url": url}, headers=headers)


def _left(client, headers):
    body = client.get("/api/limits/deep-scan", headers=headers).json()
    return body["limit"], body["used"], body["remaining"]


@pytest.mark.parametrize("headers, limit", [(WEBSITE, 1), (EXTENSION, 3)])
def test_a_caller_gets_its_own_number_of_scans(client, scans, headers, limit):
    assert _left(client, headers) == (limit, 0, limit)
    for used, letter in enumerate("abc"[:limit], start=1):
        started = _scan(client, letter, headers)
        assert (started.status_code, started.json()["scan_type"]) == (200, "deep_scan")
        assert started.json()["deep_scan_limit"]["remaining"] == limit - used

    refused = _scan(client, "d", headers)
    assert refused.status_code == 429
    detail = refused.json()["detail"]
    assert (detail["error_code"], detail["limit"], detail["remaining"]) == ("DAILY_DEEP_SCAN_LIMIT", limit, 0)
    assert f"({limit} scan{'s' if limit > 1 else ''})" in detail["message"]
    # A refused request starts nothing and is not counted.
    assert scans.await_count == limit
    assert _left(client, headers) == (limit, limit, 0)


def test_the_website_and_the_extension_share_one_count(client, scans):
    assert _scan(client, "a", WEBSITE).status_code == 200
    assert _left(client, WEBSITE) == (1, 1, 0)
    assert _left(client, EXTENSION) == (3, 1, 2)
    assert _scan(client, "b", WEBSITE).status_code == 429

    assert _scan(client, "b", EXTENSION).status_code == 200
    assert _scan(client, "c", EXTENSION).status_code == 200
    # Three scans are the most that one address gets, whichever way it asks.
    assert _scan(client, "d", EXTENSION).status_code == 429
    assert _scan(client, "d", WEBSITE).status_code == 429
    assert scans.await_count == 3


def test_a_scan_in_the_extension_uses_up_the_website_scan(client):
    assert _scan(client, "a", EXTENSION).status_code == 200
    assert _left(client, WEBSITE) == (1, 1, 0)
    assert _scan(client, "b", WEBSITE).status_code == 429


@pytest.mark.parametrize("value", ["", "website", "Extension ", "extension, website", "1"])
def test_any_other_name_gets_the_limit_of_the_website(client, value):
    assert _left(client, {"X-ES-Client": value}) == (1, 0, 1)


def test_another_address_has_its_own_count(client):
    assert _scan(client, "a", WEBSITE).status_code == 200
    neighbour = TestClient(main.app, client=("203.0.113.8", 50000))
    assert _left(neighbour, WEBSITE) == (1, 0, 1)
    assert _left(neighbour, EXTENSION) == (3, 0, 3)


@pytest.mark.parametrize("headers", [WEBSITE, EXTENSION])
def test_an_account_keeps_three_scans_of_its_own(client, monkeypatch, headers):
    main.deep_scan_usage[KEY] = {datetime.now(timezone.utc).strftime("%Y-%m-%d"): 3}
    monkeypatch.setattr(main, "_get_current_user_id", lambda _request: "user-1")
    signed_in = {"Authorization": "Bearer token", **headers}
    for letter in "abc":
        assert _scan(client, letter, signed_in).status_code == 200
    refused = _scan(client, "d", signed_in)
    assert (refused.status_code, refused.json()["detail"]["requires_login"]) == (429, False)
    assert list(main.deep_scan_usage[KEY].values()) == [3]


def test_the_count_starts_again_the_next_day(client):
    yesterday = datetime.now(timezone.utc) - timedelta(days=1)
    main.deep_scan_usage[KEY] = {yesterday.strftime("%Y-%m-%d"): 3}
    assert _left(client, WEBSITE) == (1, 0, 1)
    assert _left(client, EXTENSION) == (3, 0, 3)


def test_the_extension_also_waits_between_two_scans(client, scans, monkeypatch):
    monkeypatch.setattr(main, "ANONYMOUS_SCAN_COOLDOWN_SECONDS", 180)
    assert _scan(client, "a", EXTENSION).status_code == 200
    too_soon = _scan(client, "b", EXTENSION)
    assert (too_soon.status_code, too_soon.json()["detail"]["error_code"]) == (429, "SCAN_COOLDOWN")
    assert _left(client, EXTENSION) == (3, 1, 2)

    main._last_deep_scan_at[KEY] -= timedelta(seconds=181)
    assert _scan(client, "b", EXTENSION).status_code == 200
    assert scans.await_count == 2


def test_nobody_waits_for_a_scan_that_is_not_left(client, monkeypatch):
    monkeypatch.setattr(main, "ANONYMOUS_SCAN_COOLDOWN_SECONDS", 180)
    assert _scan(client, "a", WEBSITE).status_code == 200
    assert _scan(client, "b", WEBSITE).json()["detail"]["error_code"] == "DAILY_DEEP_SCAN_LIMIT"
    assert _scan(client, "b", EXTENSION).json()["detail"]["error_code"] == "SCAN_COOLDOWN"


@pytest.mark.parametrize("headers, limit", [(WEBSITE, 1), (EXTENSION, 3)])
@pytest.mark.parametrize("served", [True, False])
def test_a_saved_report_costs_nothing(client, scans, monkeypatch, served, headers, limit):
    monkeypatch.setitem(main.scan_results, "a" * 32, {"extension_id": "a" * 32, "status": "completed"})
    monkeypatch.setattr(main, "_rescan_state", lambda _report: (not served, False))
    answer = _scan(client, "a", headers).json()
    if served:
        assert answer["scan_type"] == "lookup"
    else:  # The server scans it again by itself.
        assert (answer["scan_type"], answer["deep_scan_limit"]["limit"]) == ("deep_scan", limit)
    assert scans.await_count == (0 if served else 1)
    assert _left(client, headers) == (limit, 0, limit)
