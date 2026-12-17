"""The record of a package's bytes is stored with its scan.

A package is uploaded and scanned through the API. Its bytes are hashed as
they arrive, and that record is kept with the report, in its file and in the
scan history, whether the scan completes or fails. It is not served.
"""

import hashlib
import importlib
import json
import sqlite3

import pytest
from fastapi.testclient import TestClient

from extension_shield.api.database import Database
from extension_shield.core import intake
from extension_shield.core.config import get_settings
from extension_shield.workflow import nodes
from tests.provider_stub import outside_network_refused, sample_package

main = importlib.import_module("extension_shield.api.main")

OWNER = "upload-owner"
AUTH = {"Authorization": "Bearer synthetic"}
PACKAGE = sample_package()
SHA = hashlib.sha256(PACKAGE).hexdigest()
RECEIVED = {
    "subject_id": f"sha256:{SHA}",
    "sha256": SHA,
    "size_bytes": len(PACKAGE),
    "source": "upload",
    "host": None,
    "hashed": "on_arrival",
}
# Each scan in the history, with the bytes it was about.
NAMED = """
    SELECT status, subject,
           json_extract(result, '$.intake.sha256'),
           json_extract(result, '$.intake.source'),
           json_extract(result, '$.intake.hashed')
    FROM scan_records
"""
_SCANNED = []


@pytest.fixture
def api(monkeypatch, tmp_path):
    monkeypatch.setenv("EXTENSION_STORAGE_PATH", str(tmp_path / "storage"))
    monkeypatch.delenv("CHROMESTATS_API_KEY", raising=False)
    get_settings.cache_clear()
    monkeypatch.setattr(main, "db", Database(str(tmp_path / "scan.db")))
    monkeypatch.setattr(main, "RESULTS_DIR", tmp_path)
    monkeypatch.setattr(main, "_get_current_user_id", lambda request: OWNER)
    intake._received.clear()
    if main.limiter is not None:
        main.limiter.reset()
    yield TestClient(main.app)
    if main.limiter is not None:
        main.limiter.reset()
    while _SCANNED:
        scan_id = _SCANNED.pop()
        main.scan_results.pop(scan_id, None)
        main.scan_status.pop(scan_id, None)
    intake._received.clear()
    monkeypatch.undo()
    get_settings.cache_clear()


def _upload(api, body=PACKAGE):
    """Upload a package and wait for its scan; the outside network is refused."""
    with outside_network_refused() as attempts:
        response = api.post(
            "/api/scan/upload",
            files={"file": ("sample.zip", body, "application/zip")},
            headers=AUTH,
        )
    assert response.status_code == 200, response.text
    assert attempts == []
    scan_id = response.json()["extension_id"]
    _SCANNED.append(scan_id)
    return scan_id


def _named(tmp_path):
    with sqlite3.connect(tmp_path / "scan.db") as connection:
        return connection.execute(NAMED).fetchall()


def test_a_completed_scan_keeps_the_record_of_its_bytes(api, tmp_path):
    scan_id = _upload(api)

    report = main.scan_results[scan_id]
    assert report["status"] == "completed" and report["governance_verdict"]
    assert report["intake"] == RECEIVED
    # What was read from the package, and what the decision is stored with,
    # are about the same bytes.
    assert report["artifact"]["file_sha256"] == SHA
    assert report["governance_bundle"]["facts"]["artifact_hash"] == RECEIVED["subject_id"]

    saved = json.loads((tmp_path / f"{scan_id}_results.json").read_text(encoding="utf-8"))
    assert saved["intake"] == RECEIVED
    assert _named(tmp_path) == [("completed", f"upload:{OWNER}:{SHA}", SHA, "upload", "on_arrival")]
    # The record was claimed by the scan; nothing is left waiting.
    assert intake._received == {}


def test_the_record_is_stored_and_not_served(api, tmp_path):
    scan_id = _upload(api)

    def served():
        response = api.get(f"/api/scan/results/{scan_id}", headers=AUTH)
        assert response.status_code == 200 and response.json()["extension_id"] == scan_id
        return response.json()

    from_memory = served()
    batch = api.post("/api/scan/batch-results", json={"extension_ids": [scan_id]}, headers=AUTH)
    main.scan_results.pop(scan_id)
    from_storage = served()

    assert "intake" not in from_memory and "intake" not in from_storage
    assert batch.status_code == 200 and '"intake"' not in batch.text
    assert _named(tmp_path)  # still in the scan history


def test_the_record_is_not_an_input_to_the_decision(api):
    report = main.scan_results[_upload(api)]

    for part in ("scoring_v2", "report_view_model", "sast_results", "permissions_analysis"):
        assert "on_arrival" not in json.dumps(report[part], default=str), part
    bundle = report["governance_bundle"]
    assert "on_arrival" not in json.dumps(bundle["signal_pack"], default=str)
    assert "on_arrival" not in json.dumps(bundle["decision"], default=str)


def test_a_scan_whose_archive_cannot_be_opened_still_says_which_bytes_it_was_given(api, tmp_path):
    not_an_archive = b"PK\x03\x04" + b"this is not a zip archive " * 8

    scan_id = _upload(api, not_an_archive)

    failed = main.scan_results[scan_id]
    digest = hashlib.sha256(not_an_archive).hexdigest()
    assert failed["status"] == "failed"
    assert failed["intake"]["sha256"] == digest and failed["intake"]["hashed"] == "on_arrival"
    assert [(row[0], *row[2:]) for row in _named(tmp_path)] == [
        ("failed", digest, "upload", "on_arrival")
    ]


def test_an_upload_that_changed_on_disk_before_its_scan_is_not_scanned(api, tmp_path, monkeypatch):
    claim = intake.claim

    def changed_first(path, source):
        with open(path, "ab") as handle:
            handle.write(b"added after the upload was received")
        return claim(path, source)

    opened = []
    monkeypatch.setattr(intake, "claim", changed_first)
    monkeypatch.setattr(nodes, "extract_extension_crx", lambda path: opened.append(path))

    scan_id = _upload(api)

    failed = main.scan_results[scan_id]
    assert failed["status"] == "failed" and "intake" not in failed
    assert opened == []
    assert [row[0] for row in _named(tmp_path)] == ["failed"]


def test_a_scan_that_fails_after_the_package_step_keeps_the_record(api, tmp_path, monkeypatch):
    def broken(**_kwargs):
        raise RuntimeError("the report could not be built")

    monkeypatch.setattr(main, "build_report_view_model_safe", broken)

    scan_id = _upload(api)

    failed = main.scan_results[scan_id]
    assert failed["status"] == "failed"
    assert failed["intake"] == RECEIVED
    assert [row[2] for row in _named(tmp_path)] == [SHA]
