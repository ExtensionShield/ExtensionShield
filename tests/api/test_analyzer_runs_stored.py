"""The run records are stored with the scan, so they can be counted later.

A package is uploaded and scanned through the API. Its four records are kept
with the report, in its file and in the scan history, where one query counts
them. A scan that fails keeps its records too.
"""

import importlib
import json
import sqlite3
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from extension_shield.api.database import Database
from extension_shield.api.scan_history import scan_record_payload
from extension_shield.core import analyzer_runs
from extension_shield.core.analyzers import sast
from extension_shield.core.config import get_settings
from extension_shield.workflow import nodes
from tests.provider_stub import outside_network_refused, sample_package

main = importlib.import_module("extension_shield.api.main")

OWNER = "upload-owner"
AUTH = {"Authorization": "Bearer synthetic"}
IDS = ["manifest.permissions", "semgrep.bundled", "entropy", "chrome_stats"]
# Runs by analyzer and outcome, over every scan in the history.
COUNT = """
    SELECT scan_records.status,
           json_extract(run.value, '$.analyzer_id'),
           json_extract(run.value, '$.outcome'),
           json_extract(run.value, '$.error.class'),
           COUNT(*)
    FROM scan_records, json_each(scan_records.result, '$.analyzer_runs') AS run
    GROUP BY 1, 2, 3, 4
    ORDER BY 1, 2
"""


@pytest.fixture
def api(monkeypatch, tmp_path):
    monkeypatch.setenv("EXTENSION_STORAGE_PATH", str(tmp_path / "storage"))
    monkeypatch.delenv("CHROMESTATS_API_KEY", raising=False)
    get_settings.cache_clear()
    monkeypatch.setattr(main, "db", Database(str(tmp_path / "scan.db")))
    monkeypatch.setattr(main, "RESULTS_DIR", tmp_path)
    monkeypatch.setattr(main, "_get_current_user_id", lambda request: OWNER)
    if main.limiter is not None:
        main.limiter.reset()
    yield TestClient(main.app)
    if main.limiter is not None:
        main.limiter.reset()
    monkeypatch.undo()
    get_settings.cache_clear()


def _upload(api):
    """Upload the sample package and wait for its scan; the outside network is refused."""
    with outside_network_refused() as attempts:
        response = api.post(
            "/api/scan/upload",
            files={"file": ("sample.zip", sample_package(), "application/zip")},
            headers=AUTH,
        )
    assert response.status_code == 200, response.text
    assert attempts == []
    scan_id = response.json()["extension_id"]
    _SCANNED.append(scan_id)
    return scan_id


def _counted(tmp_path):
    with sqlite3.connect(tmp_path / "scan.db") as connection:
        return connection.execute(COUNT).fetchall()


_SCANNED = []


@pytest.fixture(autouse=True)
def _forget_scans():
    yield
    while _SCANNED:
        scan_id = _SCANNED.pop()
        main.scan_results.pop(scan_id, None)
        main.scan_status.pop(scan_id, None)


def test_a_completed_scan_keeps_one_record_per_analyzer(api, tmp_path):
    scan_id = _upload(api)

    report = main.scan_results[scan_id]
    assert report["status"] == "completed" and report["governance_verdict"]
    runs = report["analyzer_runs"]
    assert [run["analyzer_id"] for run in runs] == IDS
    assert [run["outcome"] for run in runs] == ["match", "match", "no_match", "skipped"]
    assert all(type(run["duration_ms"]) is int and run["late"] is False for run in runs)

    # The same records are in the report's file and in the scan history.
    saved = json.loads((tmp_path / f"{scan_id}_results.json").read_text(encoding="utf-8"))
    assert saved["analyzer_runs"] == runs
    assert _counted(tmp_path) == [
        ("completed", "chrome_stats", "skipped", None, 1),
        ("completed", "entropy", "no_match", None, 1),
        ("completed", "manifest.permissions", "match", None, 1),
        ("completed", "semgrep.bundled", "match", None, 1),
    ]


def test_the_records_are_stored_and_not_served(api, tmp_path):
    scan_id = _upload(api)
    assert main.scan_results[scan_id]["analyzer_runs"]

    def served():
        response = api.get(f"/api/scan/results/{scan_id}", headers=AUTH)
        assert response.status_code == 200 and response.json()["extension_id"] == scan_id
        return response.text

    from_memory = served()
    batch = api.post("/api/scan/batch-results", json={"extension_ids": [scan_id]}, headers=AUTH)
    main.scan_results.pop(scan_id)
    from_storage = served()

    assert "analyzer_runs" not in from_memory and "analyzer_runs" not in from_storage
    assert batch.status_code == 200 and "analyzer_runs" not in batch.text
    assert _counted(tmp_path)  # still in the scan history


def test_the_rules_that_ran_out_of_time_are_stored_and_not_served(api, tmp_path, monkeypatch):
    slow = {
        "timeouts": 1, "files": 1, "by_rule": {"slow.marker.rule": 1},
        "examples": [{"file": "content.js", "rules": ["slow.marker.rule"]}],
    }
    slow["fixpoint"] = dict(slow)
    monkeypatch.setattr(sast.rule_timeouts, "record", lambda *_: slow)
    unread = {"full": 0, "part": 1, "none": 0, "why": {"unread.marker": 1}, "examples": []}
    monkeypatch.setattr(sast.trace_record, "record", lambda *_: unread)
    scan_id = _upload(api)

    saved = json.loads((tmp_path / f"{scan_id}_results.json").read_text(encoding="utf-8"))
    assert saved["sast_results"]["rule_timeouts"]["code"] == slow
    signals = saved["governance_bundle"]["signal_pack"]["sast"]
    for part in (saved["sast_results"], signals):
        assert part["flow_coverage"]["traced"] == unread
    with sqlite3.connect(tmp_path / "scan.db") as connection:
        ((row,), (record,)) = (
            connection.execute("SELECT sast_results FROM scan_results").fetchone(),
            connection.execute("SELECT result FROM scan_records").fetchone(),
        )
    assert json.loads(row)["rule_timeouts"]["code"] == slow
    assert json.loads(record)["sast_results"]["rule_timeouts"]["code"] == slow

    def served(path, **body):
        response = api.request("POST" if body else "GET", path, headers=AUTH, **body)
        assert response.status_code == 200, path
        return response.text

    answers = [
        served(f"/api/scan/results/{scan_id}"),
        served("/api/scan/batch-results", json={"extension_ids": [scan_id]}),
        served(f"/api/scan/enforcement_bundle/{scan_id}"),
    ]
    main.scan_results.pop(scan_id)
    answers.append(served(f"/api/scan/results/{scan_id}"))
    assert '"sast_results"' in answers[0] and '"sast_results"' in answers[-1]
    for text in answers:
        assert "rule_timeouts" not in text and "slow.marker.rule" not in text
        assert '"traced"' not in text and "unread.marker" not in text


def test_what_the_privacy_section_says_is_stored_and_not_served(api, tmp_path):
    scan_id = _upload(api)

    saved = json.loads((tmp_path / f"{scan_id}_results.json").read_text(encoding="utf-8"))
    # An upload has no store page.
    assert saved["governance_bundle"]["store_listing"]["privacy_section"] == {"state": "not_read", "data_types": []}

    def served(path, **body):
        response = api.request("POST" if body else "GET", path, headers=AUTH, **body)
        assert response.status_code == 200, path
        return response.text

    answers = [
        served(f"/api/scan/results/{scan_id}"),
        served("/api/scan/batch-results", json={"extension_ids": [scan_id]}),
        served(f"/api/scan/enforcement_bundle/{scan_id}"),
    ]
    main.scan_results.pop(scan_id)
    answers.append(served(f"/api/scan/results/{scan_id}"))
    assert '"store_listing"' in answers[2]
    for text in answers:
        assert '"privacy_section"' not in text


def test_the_records_are_not_part_of_what_the_decision_stored(api):
    report = main.scan_results[_upload(api)]

    for part in (
        "governance_bundle",
        "scoring_v2",
        "report_view_model",
        "sast_results",
        "permissions_analysis",
    ):
        assert "analyzer_runs" not in json.dumps(report[part], default=str), part


def test_a_scan_that_fails_in_the_analyzer_step_keeps_its_records(api, tmp_path, monkeypatch):
    class Broken:
        def __init__(self, **_kwargs):
            raise RuntimeError("the analyzers could not be set up")

    monkeypatch.setattr(nodes, "ExtensionAnalyzer", Broken)

    scan_id = _upload(api)

    failed = main.scan_results[scan_id]
    assert failed["status"] == "failed"
    assert [run["analyzer_id"] for run in failed["analyzer_runs"]] == IDS
    assert _counted(tmp_path) == [
        ("failed", analyzer_id, "error", "crash", 1) for analyzer_id in sorted(IDS)
    ]


def test_a_scan_that_fails_before_the_analyzers_says_they_were_not_attempted(
    api, tmp_path, monkeypatch
):
    def unreadable(*_args, **_kwargs):
        raise ValueError("the manifest could not be read")

    monkeypatch.setattr(nodes, "read_manifest", unreadable)

    scan_id = _upload(api)

    failed = main.scan_results[scan_id]
    assert failed["status"] == "failed"
    assert {(run["outcome"], run["reason"]) for run in failed["analyzer_runs"]} == {
        ("not_attempted", "scan_ended_first")
    }
    assert _counted(tmp_path) == [
        ("failed", analyzer_id, "not_attempted", None, 1) for analyzer_id in sorted(IDS)
    ]


def test_a_scan_that_fails_after_the_analyzers_keeps_what_they_recorded(api, tmp_path, monkeypatch):
    def broken(**_kwargs):
        raise RuntimeError("the report could not be built")

    monkeypatch.setattr(main, "build_report_view_model_safe", broken)

    scan_id = _upload(api)

    failed = main.scan_results[scan_id]
    assert failed["status"] == "failed"
    assert [run["outcome"] for run in failed["analyzer_runs"]] == [
        "match",
        "match",
        "no_match",
        "skipped",
    ]
    assert [row[:3] for row in _counted(tmp_path)] == [
        ("failed", "chrome_stats", "skipped"),
        ("failed", "entropy", "no_match"),
        ("failed", "manifest.permissions", "match"),
        ("failed", "semgrep.bundled", "match"),
    ]


def test_the_row_sent_to_the_hosted_history_holds_the_records_too():
    runs = analyzer_runs.one_per_analyzer(None, step_error="limit")
    result = {"extension_id": "a" * 32, "status": "completed", "analyzer_runs": runs}

    row = scan_record_payload(
        result, scan_id="scan-1", started_at=datetime(2026, 12, 1, tzinfo=timezone.utc)
    )

    assert row["result"]["analyzer_runs"] == runs
