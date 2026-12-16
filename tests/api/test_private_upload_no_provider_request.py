"""A private upload is never sent to a model provider.

A provider is configured for these tests: a recording stand-in on this machine.
Every connection that would leave the machine is refused and listed. A package
is uploaded and scanned to completion, then its report is read through each
endpoint. The provider must have received nothing, and nothing may have tried
to leave. A store scan in the same setup does reach the provider, which shows
the stand-in records what it is sent.
"""

import importlib
import json
import shutil

import pytest
from fastapi.testclient import TestClient

from extension_shield.api.database import Database
from extension_shield.core import store_download, store_page
from extension_shield.core.chrome_stats import ChromeStatsClient
from extension_shield.core.config import get_settings
from tests.provider_stub import ProviderStub, outside_network_refused, sample_package

main = importlib.import_module("extension_shield.api.main")

OWNER = "upload-owner"
AUTH = {"Authorization": "Bearer synthetic"}
STORE_ID = "abcdefghijklmnopabcdefghijklmnop"
STORE_URL = f"https://chromewebstore.google.com/detail/sample/{STORE_ID}"


@pytest.fixture
def provider(monkeypatch):
    with ProviderStub(
        '{"is_reasonable": false, "justification_reasoning": "from the stub"}'
    ) as stub:
        stub.configure(monkeypatch)
        yield stub


@pytest.fixture
def api(monkeypatch, tmp_path):
    monkeypatch.setenv("EXTENSION_STORAGE_PATH", str(tmp_path / "storage"))
    get_settings.cache_clear()
    monkeypatch.setattr(main, "db", Database(str(tmp_path / "scan.db")))
    monkeypatch.setattr(main, "RESULTS_DIR", tmp_path)
    monkeypatch.setattr(main, "_get_current_user_id", lambda request: OWNER)
    # Whether an id is still in the store is a separate check; it uses no model.
    monkeypatch.setattr(main, "_attach_store_status", lambda _payload: None)
    if main.limiter is not None:
        main.limiter.reset()
    yield TestClient(main.app)
    if main.limiter is not None:
        main.limiter.reset()
    monkeypatch.undo()
    get_settings.cache_clear()


@pytest.fixture
def upload(api, provider):
    """An uploaded package, scanned to completion with the outside network refused."""
    with outside_network_refused() as attempts:
        response = api.post(
            "/api/scan/upload",
            files={"file": ("sample.zip", sample_package(), "application/zip")},
            headers=AUTH,
        )
        assert response.status_code == 200, response.text
        scan_id = response.json()["extension_id"]
        try:
            yield scan_id, attempts
        finally:
            main.scan_results.pop(scan_id, None)
            main.scan_status.pop(scan_id, None)


def _report(api, scan_id):
    response = api.get(f"/api/scan/results/{scan_id}", headers=AUTH)
    assert response.status_code == 200, response.text
    return response.json()


def test_the_scan_completes_without_a_provider_request(api, provider, upload):
    scan_id, attempts = upload

    assert api.get(f"/api/scan/status/{scan_id}", headers=AUTH).json()["status"] == "completed"
    report = _report(api, scan_id)
    assert report["governance_verdict"] in ("ALLOW", "NEEDS_REVIEW", "BLOCK")
    assert report["report_view_model"]["unified_summary"]["headline"]

    saved = main.db.get_scan_result(scan_id)
    assert (saved["visibility"], saved["source"], saved["user_id"]) == ("private", "upload", OWNER)
    assert provider.requests == []
    assert attempts == []


def test_reading_the_report_makes_no_provider_request(api, provider, upload, tmp_path):
    """The report is read from memory, then from the database, then from its file."""
    scan_id, attempts = upload

    from_memory = _report(api, scan_id)
    main.scan_results.pop(scan_id)
    from_database = _report(api, scan_id)
    main.scan_results.pop(scan_id, None)
    main.db = Database(str(tmp_path / "empty.db"))
    from_file = _report(api, scan_id)

    for report in (from_database, from_file):
        assert report["governance_verdict"] == from_memory["governance_verdict"]
        assert report["report_view_model"]["unified_summary"]["headline"]
    assert provider.requests == []
    assert attempts == []


def test_the_other_report_endpoints_make_no_provider_request(api, provider, upload):
    scan_id, attempts = upload
    ids = {"extension_ids": [scan_id]}

    assert api.get(f"/api/scan/report/{scan_id}", headers=AUTH).content.startswith(b"%PDF")
    bundle = api.get(f"/api/scan/enforcement_bundle/{scan_id}", headers=AUTH)
    assert bundle.status_code == 200 and bundle.json()["verdict"]
    assert scan_id in api.post("/api/scan/batch-results", json=ids, headers=AUTH).json()
    assert api.post("/api/scan/batch-status", json=ids, headers=AUTH).status_code == 200
    assert api.get("/api/recent?limit=5", headers=AUTH).status_code == 200
    for path in ("files", "file", "icon"):
        suffix = "/manifest.json" if path == "file" else ""
        assert api.get(f"/api/scan/{path}/{scan_id}{suffix}", headers=AUTH).status_code < 500

    assert provider.requests == []
    assert attempts == []


def test_a_report_rebuilt_on_read_makes_no_provider_request(api, provider, upload, tmp_path):
    """A saved report that lost its written parts gets them back without a model."""
    scan_id, attempts = upload
    main.scan_results.pop(scan_id)
    path = tmp_path / f"{scan_id}_results.json"
    saved = json.loads(path.read_text(encoding="utf-8"))
    written = (
        "scorecard",
        "highlights",
        "layer_details",
        "consumer_insights",
        "consumer_summary",
        "unified_summary",
    )
    for part in written:
        saved["report_view_model"].pop(part, None)
    path.write_text(json.dumps(saved), encoding="utf-8")
    main.db = Database(str(tmp_path / "empty.db"))

    report = _report(api, scan_id)

    view = report["report_view_model"]
    assert view["unified_summary"]["headline"]
    assert view["consumer_summary"] and view["consumer_insights"]
    assert provider.requests == []
    assert attempts == []


def test_a_store_scan_in_the_same_setup_reaches_the_provider(api, provider, monkeypatch, tmp_path):
    package = tmp_path / f"{STORE_ID}.zip"
    package.write_bytes(sample_package())

    def download(_url):
        copy = tmp_path / "downloaded.zip"
        shutil.copyfile(package, copy)
        return {"file_path": str(copy), "file_hash": "unused"}

    monkeypatch.setattr(store_page, "fetch_listing_page", lambda _url: None)
    monkeypatch.setattr(store_download, "download_from_store", download)
    monkeypatch.setattr(ChromeStatsClient, "details", lambda self, _id: None)
    for cache in (main.scan_results, main.scan_status):
        cache.pop(STORE_ID, None)

    try:
        with outside_network_refused() as attempts:
            response = api.post("/api/scan/trigger", json={"url": STORE_URL})
            assert response.status_code == 200, response.text
            assert api.get(f"/api/scan/status/{STORE_ID}").json()["status"] == "completed"
        assert provider.requests
        assert attempts == []
    finally:
        for cache in (main.scan_results, main.scan_status):
            cache.pop(STORE_ID, None)
