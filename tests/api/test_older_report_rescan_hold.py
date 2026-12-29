"""Ordinary traffic never rescans an older report.

An older report (saved without the signal pack the decision table replays) is
served with its baseline verdict and marked `rescan_needed`. Nothing in ordinary
site traffic may start a rescan of it: not the popup, not a signed-in user opening
or re-scanning it on the website, not the history page, not a direct trigger call.
Only a person who asks for a new scan can (test_older_report_rescan), or the admin
force path.
"""

from copy import deepcopy
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from extension_shield.api import main
from extension_shield.api.database import Database
from tests.api.test_public_decision_isolation import BLOCK_GATE, WARN_GATE, _row, EXTENSION_ID

STORE_URL = f"https://chromewebstore.google.com/detail/x/{EXTENSION_ID}"
USER = "signed-in-user"
OLDER = {
    "block": lambda: _row("BLOCK", "hard_gate", [BLOCK_GATE]),
    "review": lambda: _row("NEEDS_REVIEW", "score_threshold", [WARN_GATE]),
}


@pytest.fixture
def site(monkeypatch, tmp_path):
    """The API with one older report stored, a signed-in user, and the scan
    launcher and credit spend recorded."""
    if main.limiter is not None:
        main.limiter.reset()
    launched, spent = AsyncMock(return_value=None), MagicMock()
    state = {}

    def install(row):
        state["row"] = row

    with (
        patch.object(main, "db") as db,
        patch.dict(main.scan_results, {}, clear=True),
        patch.dict(main.scan_status, {}, clear=True),
        patch.dict(main._last_deep_scan_at, {}, clear=True),
        patch.dict(main._failed_refresh_at, {}, clear=True),
        patch.object(main, "run_analysis_workflow", launched),
        patch.object(main, "_consume_deep_scan", spent),
        patch.object(main, "_get_current_user_id", return_value=USER),
        patch("extension_shield.utils.mode.get_feature_flags") as flags,
    ):
        flags.return_value.history_enabled = True
        db.scan_attempts = Database(str(tmp_path / "scan.db")).scan_attempts
        db.get_scan_result.side_effect = lambda _: deepcopy(state["row"])
        db.get_user_scan_history.side_effect = lambda **_: [deepcopy(state["row"])]
        db.user_has_extension_in_history.return_value = True
        yield TestClient(main.app), install, launched, spent
    if main.limiter is not None:
        main.limiter.reset()


def _no_scan(response, launched, spent):
    assert response.status_code == 200
    body = response.json()
    assert body["already_scanned"] is True and body["scan_type"] == "lookup"
    launched.assert_not_called()
    spent.assert_not_called()


@pytest.mark.parametrize("kind", sorted(OLDER))
def test_the_popup_never_triggers_a_scan(site, kind):
    """The popup triggers only when the results lookup says not found."""
    client, install, launched, spent = site
    install(OLDER[kind]())
    response = client.get(
        f"/api/scan/results/{EXTENSION_ID}", headers={"X-Prefer-Soft-NotFound": "true"}
    )
    assert response.status_code == 200
    body = response.json()
    assert body.get("_st") != "not_found"
    assert body["rescan_needed"] is True
    launched.assert_not_called()


@pytest.mark.parametrize("kind", sorted(OLDER))
@pytest.mark.parametrize("signed_in", [False, True])
def test_opening_an_older_report_on_the_website_starts_no_scan(site, kind, signed_in):
    """The website reads the report, then (signed in) fires a background trigger."""
    client, install, launched, spent = site
    install(OLDER[kind]())
    headers = {"Authorization": "Bearer synthetic"} if signed_in else {}
    assert client.get(f"/api/scan/results/{EXTENSION_ID}", headers=headers).status_code == 200
    _no_scan(client.post("/api/scan/trigger", json={"url": STORE_URL}, headers=headers), launched, spent)


@pytest.mark.parametrize("kind", sorted(OLDER))
def test_the_history_page_does_not_queue_it_and_its_refresh_starts_no_scan(site, kind):
    client, install, launched, spent = site
    install(OLDER[kind]())
    auth = {"Authorization": "Bearer synthetic"}
    (row,) = client.get("/api/history", headers=auth).json()["history"]
    # The history page auto-triggers only rows flagged needs_rescan.
    assert not row.get("needs_rescan")
    response = client.post(
        "/api/scan/trigger", json={"url": STORE_URL, "history_refresh": True}, headers=auth
    )
    _no_scan(response, launched, spent)


@pytest.mark.parametrize("kind", sorted(OLDER))
def test_a_direct_trigger_call_starts_no_scan(site, kind):
    client, install, launched, spent = site
    install(OLDER[kind]())
    for _ in range(3):
        _no_scan(client.post("/api/scan/trigger", json={"url": STORE_URL}), launched, spent)


@pytest.mark.parametrize("kind", sorted(OLDER))
@pytest.mark.parametrize("change", [{"status": "failed"}, {"visibility": "private"}])
def test_a_report_that_is_not_completed_or_not_public_stays_on_hold(site, kind, change):
    client, install, launched, spent = site
    install({**OLDER[kind](), **change})
    response = client.post("/api/scan/trigger", json={"url": STORE_URL, "refresh_coverage": True})
    assert (response.status_code, response.json()["detail"]) == (
        409,
        "Rescans for this older report are paused.",
    )
    launched.assert_not_awaited()
    spent.assert_not_called()


def test_the_admin_force_path_rescans_it(site, monkeypatch):
    client, install, launched, spent = site
    install(OLDER["review"]())
    monkeypatch.setenv("RESCAN_ADMIN_TOKEN", "synthetic-admin-token")
    with patch.object(main, "get_settings") as settings:
        settings.return_value.is_prod.return_value = True
        _no_scan(
            client.post("/api/scan/trigger", json={"url": STORE_URL, "force": True}), launched, spent
        )
        response = client.post(
            "/api/scan/trigger",
            json={"url": STORE_URL, "force": True},
            headers={"X-Admin-Rescan-Token": "synthetic-admin-token"},
        )
    assert response.status_code == 200
    assert response.json()["already_scanned"] is False


# The hold takes precedence over the freshness cutoff and failed-scan refresh.
PRE_CUTOFF = "2026-07-01T00:00:00+00:00"


def _aged(kind, *, timestamp=PRE_CUTOFF, status="completed"):
    row = OLDER[kind]()
    row["timestamp"] = row["created_at"] = timestamp
    row["status"] = status
    return row


@pytest.fixture
def cutoff(monkeypatch):
    monkeypatch.setenv("SCAN_FRESHNESS_CUTOFF", "2026-07-08T00:00:00+00:00")
    assert main._scan_predates_freshness_cutoff(_aged("block")) is True


@pytest.mark.parametrize("kind", sorted(OLDER))
@pytest.mark.parametrize("status", ["completed", "failed"])
@pytest.mark.parametrize("signed_in", [False, True])
def test_a_pre_cutoff_older_report_starts_no_scan(site, cutoff, kind, status, signed_in):
    client, install, launched, spent = site
    install(_aged(kind, status=status))
    headers = {"Authorization": "Bearer synthetic"} if signed_in else {}
    report = client.get(f"/api/scan/results/{EXTENSION_ID}", headers=headers)
    assert report.status_code == 200
    assert report.json()["final_verdict"] == ("BLOCK" if kind == "block" else "NEEDS_REVIEW")
    for body in ({"url": STORE_URL}, {"url": STORE_URL, "history_refresh": True}):
        _no_scan(client.post("/api/scan/trigger", json=body, headers=headers), launched, spent)


@pytest.mark.parametrize("kind", sorted(OLDER))
def test_a_valid_admin_force_request_rescans_a_pre_cutoff_older_report(site, cutoff, monkeypatch, kind):
    client, install, launched, spent = site
    install(_aged(kind))
    monkeypatch.setenv("RESCAN_ADMIN_TOKEN", "synthetic-admin-token")
    with patch.object(main, "get_settings") as settings:
        settings.return_value.is_prod.return_value = True
        for token in (None, "wrong-token"):
            headers = {"X-Admin-Rescan-Token": token} if token else {}
            _no_scan(
                client.post("/api/scan/trigger", json={"url": STORE_URL, "force": True}, headers=headers),
                launched,
                spent,
            )
        response = client.post(
            "/api/scan/trigger",
            json={"url": STORE_URL, "force": True},
            headers={"X-Admin-Rescan-Token": "synthetic-admin-token"},
        )
    assert response.status_code == 200
    assert response.json()["already_scanned"] is False
    assert response.json()["scan_type"] == "deep_scan"
