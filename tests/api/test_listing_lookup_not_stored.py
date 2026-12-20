"""A looked-up listing is decided from, and neither stored nor shown; an upload reads no store page.

A store scan whose store page step could not read the page reads it once more
in the lookup step, before the decision (ADR 0007 §4.8). The decision uses that
listing. The scan's results file, its database record and its report response
hold the decision as before, and none of them holds the lookup's own state
field. A private upload reads no store page at all. Every connection that would
leave the machine is refused and listed.
"""

import importlib
import json
import shutil
from contextlib import ExitStack
from unittest import mock

import pytest
from fastapi.testclient import TestClient

from extension_shield.api.database import Database
from extension_shield.core import store_download, store_page
from extension_shield.core.chrome_stats import ChromeStatsClient
from extension_shield.core.config import get_settings
from tests.pipeline.helpers import MODEL_SETTINGS
from tests.provider_stub import outside_network_refused, sample_package

main = importlib.import_module("extension_shield.api.main")

OWNER = "lookup-owner"
AUTH = {"Authorization": "Bearer synthetic"}
STORE_ID = "abcdefghijklmnopabcdefghijklmnop"
STORE_URL = f"https://chromewebstore.google.com/detail/sample/{STORE_ID}"
PAGE = (
    "<html><body><h1>Sample Listing</h1>"
    "<div><div><h2>Privacy</h2></div>"
    "<p>Personally identifiable information</p><p>Location</p>"
    "</div></body></html>"
)


@pytest.fixture
def api(monkeypatch, tmp_path):
    """The API with its storage, database and results in ``tmp_path``, and no model.

    The process-wide scan tables, deep-scan counts and cooldowns start empty and
    are put back afterwards, so a scan here spends nothing a later test counts.
    """
    monkeypatch.setenv("EXTENSION_STORAGE_PATH", str(tmp_path / "storage"))
    for name in MODEL_SETTINGS:
        monkeypatch.delenv(name, raising=False)
    get_settings.cache_clear()
    monkeypatch.setattr(main, "db", Database(str(tmp_path / "scan.db")))
    monkeypatch.setattr(main, "RESULTS_DIR", tmp_path)
    monkeypatch.setattr(main, "_get_current_user_id", lambda request: OWNER)
    if main.limiter is not None:
        main.limiter.reset()
    tables = (
        main.scan_results,
        main.scan_status,
        main.scan_source,
        main.scan_user_ids,
        main.deep_scan_usage,
        main._last_deep_scan_at,  # pylint: disable=protected-access
        main._running_store_scans,  # pylint: disable=protected-access
        main._failed_refresh_at,  # pylint: disable=protected-access
    )
    with ExitStack() as stack:
        for table in tables:
            stack.enter_context(mock.patch.dict(table, {}, clear=True))
        yield TestClient(main.app)
    if main.limiter is not None:
        main.limiter.reset()
    monkeypatch.undo()
    get_settings.cache_clear()


def test_a_looked_up_listing_is_decided_from_and_not_stored_or_shown(api, monkeypatch, tmp_path):
    package = tmp_path / f"{STORE_ID}.zip"
    package.write_bytes(sample_package())
    answers, reads = [None, PAGE], []

    def page(url):
        reads.append(url)
        return answers.pop(0) if answers else None

    def download(_url):
        copy = tmp_path / "downloaded.zip"
        shutil.copyfile(package, copy)
        return {"file_path": str(copy), "file_hash": "unused"}

    monkeypatch.setattr(store_page, "fetch_listing_page", page)
    monkeypatch.setattr(store_download, "download_from_store", download)
    monkeypatch.setattr(ChromeStatsClient, "details", lambda self, _id: None)
    # Reading a report checks whether the extension is still listed; that check is
    # not the scan's and is left out here.
    monkeypatch.setattr(main, "_attach_store_status", lambda _payload: None)

    with outside_network_refused() as attempts:
        response = api.post("/api/scan/trigger", json={"url": STORE_URL})
        assert response.status_code == 200, response.text
        assert api.get(f"/api/scan/status/{STORE_ID}").json()["status"] == "completed"
        shown = api.get(f"/api/scan/results/{STORE_ID}")
    assert attempts == []
    # The store page step's read, then the lookup's.
    assert reads == [STORE_URL, STORE_URL]

    results_file = (tmp_path / f"{STORE_ID}_results.json").read_text(encoding="utf-8")
    saved = json.loads(results_file)
    listing = saved["governance_bundle"]["store_listing"]
    assert listing["extraction"]["status"] == "ok"
    assert {"pii", "location"} <= set(listing["declared_data_categories"])

    assert shown.status_code == 200, shown.text
    record = json.dumps(main.db.get_scan_result(STORE_ID), default=str)
    for text in (results_file, record, shown.text):
        assert "listing_lookup" not in text


def test_an_upload_reads_no_store_page(api, monkeypatch):
    reads = []
    monkeypatch.setattr(store_page, "fetch_listing_page", lambda url: reads.append(url))

    with outside_network_refused() as attempts:
        response = api.post(
            "/api/scan/upload",
            files={"file": ("sample.zip", sample_package(), "application/zip")},
            headers=AUTH,
        )
        assert response.status_code == 200, response.text
        scan_id = response.json()["extension_id"]
    assert api.get(f"/api/scan/status/{scan_id}", headers=AUTH).json()["status"] == "completed"
    saved = main.db.get_scan_result(scan_id)
    assert saved["visibility"] == "private"
    assert reads == []
    assert attempts == []
