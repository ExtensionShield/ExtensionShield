"""Failed scans store and return only fixed messages.

Covers the four workflow steps that can fail, every client read path for a
stored error, and the message the website shows for each kind of failure.
"""

from __future__ import annotations

import asyncio
import zipfile
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from extension_shield.api import main
from extension_shield.api.scan_attempts import INTERRUPTED
from extension_shield.utils.client_errors import (
    ANALYSIS_FAILED_MESSAGE,
    ARCHIVE_UNREADABLE_MESSAGE,
    CLIENT_MESSAGES,
    DOWNLOAD_FAILED_MESSAGE,
    PACKAGE_TOO_LARGE_MESSAGE,
    RATE_LIMITED_MESSAGE,
    SCAN_FAILED_MESSAGE,
    SCAN_INTERRUPTED_MESSAGE,
    SERVICE_UNAVAILABLE_MESSAGE,
    client_error,
    failure_message,
)
from extension_shield.workflow import nodes

EXTENSION_ID = "abcdefghijklmnopabcdefghijklmnop"
STORE_URL = f"https://chromewebstore.google.com/detail/x/{EXTENSION_ID}"
SERVER_PATH = "/app/extensions_storage/abcdefghijklmnop/source.crx"


class LocalStorageError(OSError):
    """An exception class whose name must not reach a client."""


# (label, exception, outage?) — one per kind of failure the website tells apart.
FAILURES = [
    ("file", LocalStorageError(f"[Errno 2] No such file or directory: '{SERVER_PATH}'"), False),
    ("http", RuntimeError(f"HTTP 404 fetching {SERVER_PATH}"), False),
    ("api_key", RuntimeError(f"Error code: 401 - Incorrect API key provided: sk-proj-abc at {SERVER_PATH}"), True),
    ("authentication", RuntimeError(f"Authentication failed reading {SERVER_PATH}"), True),
    ("connection", ConnectionRefusedError(f"[Errno 61] Connection refused: {SERVER_PATH}"), True),
    ("connection_111", ConnectionRefusedError(f"[Errno 111] Connection refused: {SERVER_PATH}"), True),
    ("timeout", TimeoutError(f"Read timeout after 30s: {SERVER_PATH}"), True),
    ("quota", RuntimeError(f"token_quota_reached for org at {SERVER_PATH}"), True),
    ("forbidden", RuntimeError(f"HTTP 403 Forbidden: {SERVER_PATH}"), True),
    ("llm", RuntimeError(f"LLM service unreachable: {SERVER_PATH}"), True),
    ("download_service", RuntimeError(f"chrome-stats returned 500 for {SERVER_PATH}"), True),
]

LEAKS = (SERVER_PATH, "/app/", "Errno", "Traceback", "LocalStorageError", "RuntimeError",
         "ConnectionRefusedError", "TimeoutError", "sk-proj")


def _assert_clean(message: str) -> None:
    assert message in CLIENT_MESSAGES, message
    for leak in LEAKS:
        assert leak not in message, (leak, message)


# --- writes: the workflow steps -------------------------------------------------


def _chromestats(exc):
    downloader = MagicMock()
    downloader.download.side_effect = exc
    with patch.object(nodes, "ChromeStatsClient", return_value=downloader):
        return nodes.chromestats_downloader_node({"chrome_extension_path": EXTENSION_ID})


def _downloader(exc):
    with patch.object(nodes.store_download, "download_from_store", side_effect=exc):
        return nodes.extension_downloader_node({"chrome_extension_path": STORE_URL})


def _manifest(exc, tmp_path):
    with patch.object(nodes, "resolve_extension_root", return_value=None), \
         patch.object(nodes, "read_manifest", side_effect=exc):
        return nodes.manifest_parser_node({"extension_dir": str(tmp_path)})


def _analyzer(exc, tmp_path):
    analyzer = MagicMock()
    analyzer.analyze.side_effect = exc
    with patch.object(nodes, "ExtensionAnalyzer", return_value=analyzer):
        return nodes.extension_analyzer_node(
            {"extension_dir": str(tmp_path), "manifest_data": {}, "extension_metadata": {}}
        )


STEPS = [
    ("chromestats_download", lambda exc, tmp: _chromestats(exc), DOWNLOAD_FAILED_MESSAGE),
    ("download", lambda exc, tmp: _downloader(exc), DOWNLOAD_FAILED_MESSAGE),
    ("manifest", _manifest, ARCHIVE_UNREADABLE_MESSAGE),
    ("analysis", _analyzer, ANALYSIS_FAILED_MESSAGE),
]


@pytest.mark.parametrize("step, run, own_message", STEPS, ids=[s[0] for s in STEPS])
@pytest.mark.parametrize("label, exc, outage", FAILURES, ids=[f[0] for f in FAILURES])
def test_a_failed_step_saves_a_fixed_message(step, run, own_message, label, exc, outage, tmp_path):
    command = run(exc, tmp_path)
    error = command.update["error"]
    _assert_clean(error)
    assert error == (SERVICE_UNAVAILABLE_MESSAGE if outage else own_message)


def test_a_package_over_the_file_limit_is_too_large_not_undownloadable(tmp_path):
    archive = tmp_path / "many.zip"
    with zipfile.ZipFile(archive, "w") as zf:
        for i in range(3):
            zf.writestr(f"f{i}.js", b"x")
    settings = MagicMock(
        zip_extract_max_files=2,
        zip_extract_max_uncompressed_bytes=10**9,
        extension_storage_path=str(tmp_path),
    )
    with patch("extension_shield.utils.extension.get_settings", return_value=settings), \
         patch.object(nodes.store_download, "download_from_store", return_value={"file_path": str(archive)}):
        command = nodes.extension_downloader_node({"chrome_extension_path": STORE_URL})
    error = command.update["error"]
    _assert_clean(error)
    assert error == PACKAGE_TOO_LARGE_MESSAGE != DOWNLOAD_FAILED_MESSAGE


def test_a_rate_limited_analysis_keeps_partial_results_with_a_fixed_note(tmp_path):
    command = _analyzer(RuntimeError(f"429 rate limit exceeded for {SERVER_PATH}"), tmp_path)
    assert command.goto == nodes.PRIVACY_COMPLIANCE_NODE
    assert command.update["analysis_results"]["error"] == RATE_LIMITED_MESSAGE


def test_invalid_input_keeps_its_message():
    with patch.object(nodes, "is_local_extension_crx_file", return_value=False), \
         patch.object(nodes, "is_chrome_extension_id", return_value=False):
        command = nodes.extension_path_routing_node({"chrome_extension_path": "not a url"})
    assert command.update["error"] in CLIENT_MESSAGES


# --- the failure payload built from the workflow's final state -------------------


@pytest.mark.parametrize("label, exc, outage", FAILURES, ids=[f[0] for f in FAILURES])
@pytest.mark.parametrize("saved_by", ["fixed", "raw"])
def test_the_failure_payload_carries_a_fixed_message(label, exc, outage, saved_by):
    # "fixed": what the steps save now. "raw": exception text from an older
    # build or any other writer, which must not pass through either.
    saved = failure_message(exc, ANALYSIS_FAILED_MESSAGE) if saved_by == "fixed" else str(exc)
    graph = SimpleNamespace(ainvoke=AsyncMock(return_value={"status": "failed", "error": saved}))
    with patch.object(main, "build_pipeline", return_value=graph), \
         patch.object(main, "_persist_scan_failure") as persist:
        payload = asyncio.run(main.run_analysis_workflow(STORE_URL, EXTENSION_ID))
    main.scan_status.pop(EXTENSION_ID, None)
    _assert_clean(payload["error"])
    assert persist.call_args.args[1]["error"] == payload["error"]
    if outage:
        assert payload["error"] == SERVICE_UNAVAILABLE_MESSAGE
        assert payload["error_code"] == 503
    else:
        assert "error_code" not in payload


# --- reads: every client path for a stored error --------------------------------


def _failed_row(error):
    return {
        "extension_id": EXTENSION_ID,
        "extension_name": EXTENSION_ID,
        "url": STORE_URL,
        "status": "failed",
        "visibility": "public",
        "error": error,
        "metadata": {},
        "manifest": {},
    }


@pytest.fixture
def client():
    if main.limiter is not None:
        main.limiter.reset()
    return TestClient(main.app)


RAW = [str(exc) for _, exc, _ in FAILURES]


@pytest.mark.parametrize("raw", RAW)
def test_status_serves_a_saved_raw_error_as_a_fixed_message(client, raw):
    with patch.dict(main.scan_results, {EXTENSION_ID: _failed_row(raw)}), \
         patch.dict(main.scan_status, {EXTENSION_ID: "failed"}):
        body = client.get(f"/api/scan/status/{EXTENSION_ID}").json()
    _assert_clean(body["error"])
    assert body["error"] == client_error(raw)


@pytest.mark.parametrize("raw", RAW)
def test_a_scan_attempt_serves_a_saved_raw_error_as_a_fixed_message(client, raw):
    attempts = MagicMock()
    attempts.get.return_value = {
        "attempt_id": "a1", "extension_id": EXTENSION_ID, "status": "failed",
        "lease_expires_at": "2026-12-10T00:00:00+00:00", "error": raw, "error_code": None,
    }
    with patch.object(main.db, "scan_attempts", attempts, create=True):
        response = client.get(f"/api/scan/status/{EXTENSION_ID}", params={"attempt_id": "a1"})
    assert response.status_code == 200, response.text
    _assert_clean(response.json()["error"])


@pytest.mark.parametrize("raw", RAW)
def test_results_serve_a_saved_raw_error_as_a_fixed_message(client, raw):
    with patch.dict(main.scan_results, {EXTENSION_ID: _failed_row(raw)}):
        response = client.get(f"/api/scan/results/{EXTENSION_ID}")
    body = response.json()
    assert "error" in body, body
    _assert_clean(body["error"])


@pytest.mark.parametrize("raw", RAW)
def test_batch_results_serve_a_saved_raw_error_as_a_fixed_message(client, raw):
    with patch.object(main, "_lookup_scan_result", return_value=deepcopy(_failed_row(raw))):
        body = client.post("/api/scan/batch-results", json={"extension_ids": [EXTENSION_ID]}).json()
    _assert_clean(body[EXTENSION_ID]["error"])


def test_batch_status_returns_no_error_text(client):
    with patch.dict(main.scan_results, {EXTENSION_ID: _failed_row(RAW[0])}), \
         patch.dict(main.scan_status, {EXTENSION_ID: "failed"}):
        body = client.post("/api/scan/batch-status", json={"extension_ids": [EXTENSION_ID]}).json()
    assert body == {"statuses": {EXTENSION_ID: {"scanned": False, "status": "failed"}}}


# --- the allowlist ------------------------------------------------------------


def test_known_messages_pass_unchanged():
    for message in CLIENT_MESSAGES:
        assert client_error(message) == message


def test_the_outage_message_and_interrupted_message_are_unchanged():
    assert SERVICE_UNAVAILABLE_MESSAGE == (
        "ExtensionShield is temporarily unavailable. We're working to restore service "
        "and will be back shortly. Please try again in a few minutes."
    )
    assert main.SERVICE_UNAVAILABLE_MESSAGE == SERVICE_UNAVAILABLE_MESSAGE
    assert INTERRUPTED == SCAN_INTERRUPTED_MESSAGE


def test_anything_else_is_a_generic_failure():
    assert client_error(f"KeyError: 'x' in {SERVER_PATH}") == SCAN_FAILED_MESSAGE
    assert client_error("") == ""
    assert client_error(None) == ""


# --- what the website shows ---------------------------------------------------
# A line-for-line model of the website's branches on a failed status:
# realScanService.js _checkScanStatusInner (207-210), ScanContext.jsx (127-144)
# and ScanProgressPage.jsx (107-112 and the display effect at 185-190).

CONNECTION_DOWN = "Connection is down try back in a while"


def _js_status(data):
    error = data.get("error")
    if error and (
        data.get("error_code") in (401, 503)
        or any(s in error for s in ("API key", "Invalid API key", "SERVICE_UNAVAILABLE", "temporarily unavailable"))
    ):
        return {"status": "failed", "error": SERVICE_UNAVAILABLE_MESSAGE, "error_code": 503}
    return data


def _scan_page(status):
    error = status.get("error") or ""
    if status.get("error_code") in (401, 503, 403) or any(s in error for s in (
        "API key", "Invalid API key", "Authentication", "sk-proj", "Connection refused", "Errno 61",
        "LLM service", "quota", "token_quota", "SERVICE_UNAVAILABLE", "temporarily unavailable",
    )):
        return SERVICE_UNAVAILABLE_MESSAGE
    return error or "Scan failed on the server."


def _progress_page(status):
    error = status.get("error") or ""
    if status.get("error_code") == 401 or "API key" in error or "Connection is down" in error:
        return CONNECTION_DOWN
    if any(s in error for s in ("API key", "Invalid API key", "Authentication", "401", "sk-proj")):
        return CONNECTION_DOWN
    return error


def _old_payload(raw):
    """The node-failure payload before this change: raw text, no error code."""
    from extension_shield.governance.retired_evidence import mentions_retired_provider

    text = SERVICE_UNAVAILABLE_MESSAGE if mentions_retired_provider(raw) else raw
    for phrase in ("Google CRX", "ChromeStats", "chrome-stats", "chromestats"):
        text = text.replace(phrase, "download source")
    return {"status": "failed", "error": text}


def _new_payload(raw):
    error = client_error(failure_message(RuntimeError(raw), ANALYSIS_FAILED_MESSAGE))
    payload = {"status": "failed", "error": error}
    if error == SERVICE_UNAVAILABLE_MESSAGE:
        payload["error_code"] = 503
    return payload


def _shown(payload):
    status = _js_status(payload)
    return {"scan": _scan_page(status), "progress": _progress_page(status)}


FIXED_CLIENT_TEXT = {SERVICE_UNAVAILABLE_MESSAGE, CONNECTION_DOWN, "Scan failed on the server."}


def _landing_changes():
    changes = []
    for raw in RAW:
        before, after = _shown(_old_payload(raw)), _shown(_new_payload(raw))
        for page in ("scan", "progress"):
            assert after[page] in CLIENT_MESSAGES | FIXED_CLIENT_TEXT, (raw, page, after[page])
            if before[page] in FIXED_CLIENT_TEXT and before[page] != after[page]:
                changes.append((raw, page, before[page], after[page]))
    return changes


def test_the_website_shows_only_fixed_text():
    _landing_changes()


def test_the_scan_page_lands_on_the_same_message_for_every_existing_class():
    assert [c for c in _landing_changes() if c[1] == "scan"] == []


def test_the_progress_page_changes_only_for_credentials_failures_without_api_key():
    # Accepted wording change: a credentials failure whose text does not say
    # "API key" now shows the standard outage message on the progress page,
    # as every other credentials failure already does.
    changes = [c for c in _landing_changes() if c[1] == "progress"]
    assert changes == [
        (str(FAILURES[3][1]), "progress", CONNECTION_DOWN, SERVICE_UNAVAILABLE_MESSAGE),
    ]
    for raw in ("Authentication failed", "Error code: 401", "sk-proj-abc rejected"):
        before, after = _shown(_old_payload(raw)), _shown(_new_payload(raw))
        assert before["progress"] == CONNECTION_DOWN
        assert after == {"scan": SERVICE_UNAVAILABLE_MESSAGE, "progress": SERVICE_UNAVAILABLE_MESSAGE}
