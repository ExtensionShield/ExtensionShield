"""A scan's evidence record is stored with the scan.

A package is uploaded and scanned through the API. The record of what the
verdict rests on is kept with the report, in its file and in the scan history,
and still verifies when it is read back from either. It is not served. A scan
that does not complete stores no record, and the writer can be turned off.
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
from extension_shield.governance import evidence_record as er
from tests.provider_stub import SAMPLE_VERDICT, outside_network_refused, sample_package

main = importlib.import_module("extension_shield.api.main")

OWNER = "upload-owner"
AUTH = {"Authorization": "Bearer synthetic"}
PACKAGE = sample_package()
SHA = hashlib.sha256(PACKAGE).hexdigest()
_SCANNED = []


@pytest.fixture
def api(monkeypatch, tmp_path):
    monkeypatch.setenv("EXTENSION_STORAGE_PATH", str(tmp_path / "storage"))
    monkeypatch.delenv("CHROMESTATS_API_KEY", raising=False)
    monkeypatch.delenv("EVIDENCE_RECORD", raising=False)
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


def _history(tmp_path):
    """Each scan in the history: its status and the result it was stored with."""
    with sqlite3.connect(tmp_path / "scan.db") as connection:
        rows = connection.execute("SELECT status, result FROM scan_records").fetchall()
    return [(status, json.loads(result)) for status, result in rows]


def test_a_completed_scan_stores_the_record_of_what_its_verdict_rests_on(api, tmp_path):
    scan_id = _upload(api)

    report = main.scan_results[scan_id]
    record = report["evidence_record"]
    assert report["status"] == "completed" and report["governance_verdict"] == SAMPLE_VERDICT
    assert er.problems(record) == []
    assert record["scan"]["scan_id"] == scan_id
    assert record["decision"]["verdict"] == SAMPLE_VERDICT
    assert record["decision"]["deciding_row"] == (
        report["governance_bundle"]["decision"]["deciding_row"]
    )
    # The bytes that were uploaded, as they were hashed on arrival.
    assert record["subject"]["id"] == f"sha256:{SHA}" == record["inputs"]["subject_id"]
    assert record["subject"]["size_bytes"] == len(PACKAGE)
    assert record["subject"]["acquisition"] == {
        "source": "upload",
        "host": None,
        "hashed": "on_arrival",
    }
    assert record["subject"]["container"]["type"] == report["artifact"]["container"]
    assert record["runs"] == report["analyzer_runs"]


def test_the_record_still_verifies_when_read_back_from_the_file_and_the_history(api, tmp_path):
    scan_id = _upload(api)
    record = main.scan_results[scan_id]["evidence_record"]

    saved = json.loads((tmp_path / f"{scan_id}_results.json").read_text(encoding="utf-8"))
    [(status, kept)] = _history(tmp_path)

    assert status == "completed"
    for stored in (saved, kept):
        with outside_network_refused() as attempts:
            read_back = er.read(stored)
            assert er.replay_differences(read_back) == []
        assert attempts == []
        assert read_back == record
        assert read_back["hashes"] == record["hashes"]


def test_the_record_is_stored_and_not_served(api, tmp_path):
    scan_id = _upload(api)

    def served():
        response = api.get(f"/api/scan/results/{scan_id}", headers=AUTH)
        assert response.status_code == 200 and response.json()["extension_id"] == scan_id
        return response.text

    from_memory = served()
    batch = api.post("/api/scan/batch-results", json={"extension_ids": [scan_id]}, headers=AUTH)
    bundle = api.get(f"/api/scan/enforcement_bundle/{scan_id}", headers=AUTH)
    main.scan_results.pop(scan_id)
    from_storage = served()

    assert batch.status_code == 200 and bundle.status_code == 200
    for text in (from_memory, from_storage, batch.text, bundle.text):
        assert '"evidence_record"' not in text and er.RECORD_KIND not in text
    assert _history(tmp_path)[0][1]["evidence_record"]["record_kind"] == er.RECORD_KIND


def test_the_record_is_not_an_input_to_the_report(api):
    report = main.scan_results[_upload(api)]
    record_hash = report["evidence_record"]["hashes"]["record"]

    for part in ("scoring_v2", "report_view_model", "governance_bundle", "summary"):
        text = json.dumps(report.get(part), default=str)
        assert er.RECORD_KIND not in text and record_hash not in text, part


def test_a_scan_that_does_not_complete_stores_no_record(api, tmp_path, monkeypatch):
    not_an_archive = b"PK\x03\x04" + b"this is not a zip archive " * 8
    unopened = main.scan_results[_upload(api, not_an_archive)]

    def broken(**_kwargs):
        raise RuntimeError("the report could not be built")

    # This one fails after its decision was made.
    monkeypatch.setattr(main, "build_report_view_model_safe", broken)
    after_the_decision = main.scan_results[_upload(api)]

    for failed in (unopened, after_the_decision):
        assert failed["status"] == "failed" and not failed.get("evidence_record")
    assert [(status, kept.get("evidence_record")) for status, kept in _history(tmp_path)] == [
        ("failed", None),
        ("failed", None),
    ]
    with pytest.raises(er.RecordRefused, match="holds no decision"):
        er.read(unopened)


def test_with_the_writer_off_a_scan_completes_and_stores_no_record(api, tmp_path, monkeypatch):
    monkeypatch.setenv("EVIDENCE_RECORD", "off")

    scan_id = _upload(api)

    report = main.scan_results[scan_id]
    assert report["status"] == "completed" and report["governance_verdict"] == SAMPLE_VERDICT
    assert report["evidence_record"] is None
    saved = json.loads((tmp_path / f"{scan_id}_results.json").read_text(encoding="utf-8"))
    assert saved["evidence_record"] is None
    # It reads as a scan stored before the record existed.
    old = er.read(saved)
    assert old["record_version"] == "0" and old["decision"]["verdict"] == SAMPLE_VERDICT
    assert old["subject"]["sha256"] == SHA and old["runs"] == report["analyzer_runs"]
