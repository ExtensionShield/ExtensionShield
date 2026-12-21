"""A scan writes no marker anywhere, on any path, and still says what happened.

Scans run through the API on each path (langgraph, typed and compare), from
the store and from an upload, one at a time and side by side, through the
workflow alone both synchronously and not, and failing in each way a scan can
fail. The package, the upload, the store listing, the requests and the
settings carry the markers of ``tests/privacy/markers.py``. No record of this
package's at any level, no library's record from the level the service writes
it at, nothing printed and no warning holds one, and each scan still says what
happened: the step, the outcome, counts, and an exception's type and place.
"""

import asyncio
import importlib
import logging
import shutil
from collections import Counter
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from typing import Dict, List, Optional

import pytest
from fastapi.testclient import TestClient

from extension_shield.api.database import Database
from extension_shield.core import store_download, store_liveness, store_page
from extension_shield.core.analyzers.permissions import PermissionsAnalyzer
from extension_shield.core.chrome_stats import ChromeStatsClient
from extension_shield.core.config import get_settings
from extension_shield.core.narration import UPLOAD_SCAN
from extension_shield.governance.rules_engine import RulesEngine
from extension_shield.pipeline import compare, select
from extension_shield.pipeline.types import PipelineMode
from extension_shield.utils.client_errors import (
    ARCHIVE_UNREADABLE_MESSAGE,
    DOWNLOAD_FAILED_MESSAGE,
    SERVICE_UNAVAILABLE_MESSAGE,
)
from extension_shield.workflow.state import WorkflowStatus
from scripts.scoring import evidence_bundles as eb
from tests.pipeline.helpers import MODEL_SETTINGS
from tests.privacy.markers import (
    ADDRESS,
    LISTING,
    MARK,
    STORE_IDS,
    Seen,
    escaping_entry,
    leaks,
    marked_package,
    not_an_archive,
    unreadable_manifest,
    watching,
)
from tests.provider_stub import (
    ACCEPTED_SECTIONS,
    ACCEPTED_SUMMARY,
    ProviderStub,
    narrating,
    outside_network_refused,
)

main = importlib.import_module("extension_shield.api.main")

OWNER = "upload-owner"
HEADERS = {"Authorization": "Bearer synthetic", "X-Forwarded-For": ADDRESS}
MODES = [mode.value for mode in PipelineMode]
COMPARE_LINE = "[PIPELINE_COMPARE] "


def store_url(extension_id: str) -> str:
    return f"https://chromewebstore.google.com/detail/notes/{extension_id}"


@dataclass
class Scan:
    seen: Seen
    forbidden: List[str]
    status: str
    attempts: List[str]
    error: Optional[str] = None

    def leaks(self) -> List[str]:
        return leaks(self.seen, self.forbidden)


@pytest.fixture(scope="module")
def stub():
    with ProviderStub(narrating(ACCEPTED_SUMMARY, ACCEPTED_SECTIONS)) as running:
        yield running


@contextmanager
def service(work, mode, stub, package=None):
    """The API on ``mode`` with its storage, database and results under ``work``.

    The store answers from ``work``; the model is the stub, holding the token
    marker as its key; every other outside connection is refused and listed.
    """
    source = work / "store" / "package.zip"
    source.parent.mkdir(parents=True, exist_ok=True)
    source.write_bytes(marked_package() if package is None else package)

    def download(_url):
        # Into the storage folder, as the store download writes it.
        target = work / MARK["storage"] / f"{MARK['file']}.zip"
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        return {"file_path": str(target), "file_hash": "unused"}

    caches = (main.scan_results, main.scan_status, main.scan_source, main.scan_user_ids)
    before = [set(cache) for cache in caches]
    with ExitStack() as stack:
        mp = stack.enter_context(pytest.MonkeyPatch.context())
        for name in (*MODEL_SETTINGS, "CHROMESTATS_API_KEY"):
            mp.delenv(name, raising=False)
        stub.configure(mp)
        mp.setenv("RITS_API_KEY", MARK["token"])
        mp.setenv("SCAN_PIPELINE", mode)
        mp.setenv("SCAN_FRESHNESS_CUTOFF", MARK["setting"])
        mp.setenv("EXTENSION_STORAGE_PATH", str(work / MARK["storage"]))
        get_settings.cache_clear()
        stack.callback(get_settings.cache_clear)
        mp.setattr(main, "db", Database(str(work / "scan.db")))
        mp.setattr(main, "RESULTS_DIR", work)
        mp.setattr(main, "_get_current_user_id", lambda request: OWNER)
        mp.setattr(store_page, "fetch_listing_page", lambda _url: LISTING)
        mp.setattr(store_download, "download_from_store", download)
        mp.setattr(ChromeStatsClient, "details", lambda self, _id: None)
        mp.setattr(store_liveness, "probe_store_availability", _probe_refused)
        if main.limiter is not None:
            main.limiter.reset()
            stack.callback(main.limiter.reset)

        def forget():
            for cache, kept in zip(caches, before):
                for key in set(cache) - kept:
                    cache.pop(key, None)

        stack.callback(forget)
        attempts = stack.enter_context(outside_network_refused())
        yield TestClient(main.app, raise_server_exceptions=False), mp, attempts


def _probe_refused(extension_id):
    """The store's availability check, answered as a refused connection that names its URL."""
    raise OSError(f"{store_url(extension_id)}?{MARK['query']}=1 refused: {MARK['message']}")


def forbidden(work, stub, *ids) -> List[str]:
    return [*MARK.values(), *STORE_IDS, *ids, str(work), ADDRESS, stub.url]


def upload(api, data, name=None):
    return api.post(
        "/api/scan/upload",
        files={"file": (name or f"{MARK['upload']}.zip", data, "application/zip")},
        headers=HEADERS,
    )


def read_everything(api, scan_id) -> Dict[str, int]:
    """Every read of a scan, each with a marker in its query, and two that match no scan."""
    query = {"q": MARK["request"]}
    paths = (
        f"/api/scan/status/{scan_id}",
        f"/api/scan/results/{scan_id}",
        f"/api/scan/report/{scan_id}",
        f"/api/scan/files/{scan_id}",
        f"/api/scan/file/{scan_id}/manifest.json",
        f"/api/scan/file/{scan_id}/{MARK['request']}.js",
        f"/api/scan/icon/{scan_id}",
        f"/api/scan/enforcement_bundle/{scan_id}",
        f"/api/scan/status/{MARK['request']}",
        f"/api/{MARK['request']}/missing",
    )
    statuses = {path: api.get(path, params=query, headers=HEADERS).status_code for path in paths}
    statuses["recent"] = api.get(
        "/api/recent", params={"search": MARK["request"]}, headers=HEADERS
    ).status_code
    statuses["batch"] = api.post(
        "/api/scan/batch-status",
        json={"extension_ids": [scan_id, MARK["request"]]},
        headers=HEADERS,
    ).status_code
    statuses["delete"] = api.delete(f"/api/scan/{scan_id}", params=query, headers=HEADERS).status_code
    return statuses


def status_of(api, scan_id) -> str:
    return api.get(f"/api/scan/status/{scan_id}", headers=HEADERS).json().get("status")


# --- one scan on each path, from the store and from an upload ------------------------


@pytest.fixture(scope="module")
def scans(tmp_path_factory, stub) -> Dict[tuple, Scan]:
    done = {}
    for mode in MODES:
        for route in ("store", "upload"):
            work = tmp_path_factory.mktemp(f"{mode}-{route}")
            with service(work, mode, stub) as (api, _, attempts), watching() as seen:
                if route == "store":
                    scan_id = STORE_IDS[0]
                    response = api.post(
                        "/api/scan/trigger", json={"url": store_url(scan_id)}, headers=HEADERS
                    )
                else:
                    response = upload(api, marked_package())
                    scan_id = response.json().get("extension_id")
                assert response.status_code == 200, response.text
                status = status_of(api, scan_id)
                read_everything(api, scan_id)
            done[mode, route] = Scan(seen, forbidden(work, stub, scan_id), status, attempts)
    return done


CASES = [(mode, route) for mode in MODES for route in ("store", "upload")]


@pytest.mark.parametrize("mode, route", CASES)
def test_no_marker_reaches_a_record_an_output_or_a_warning(scans, mode, route):
    scan = scans[mode, route]
    assert scan.leaks() == []
    assert scan.attempts == []


@pytest.mark.parametrize("mode, route", CASES)
def test_the_scan_still_says_what_happened(scans, mode, route):
    scan = scans[mode, route]
    assert scan.status == "completed"
    said = [record.getMessage() for record in scan.seen.records]
    for step in ("scan_started", "executing_workflow", "saving_to_database", "scan_complete"):
        assert any(f"[TIMELINE] {step}" in line for line in said), step
    # The access line has its own logger and handler, and goes to standard output.
    access = [line for line in scan.seen.stdout.splitlines() if " access method=" in line]
    start = "/api/scan/trigger" if route == "store" else "/api/scan/upload"
    assert any(f"route={start} status=200 outcome=ok" in line for line in access), access
    assert any("route=/api/scan/status/{extension_id} status=200" in line for line in access)
    assert any("route=<unmatched> status=404 outcome=not_found" in line for line in access)


@pytest.mark.parametrize("route", ["store", "upload"])
def test_compare_mode_adds_its_one_line_and_nothing_of_the_typed_run(scans, route):
    alone, both = scans["langgraph", route], scans["compare", route]
    lines = [r for r in both.seen.records if r.getMessage().startswith(COMPARE_LINE)]
    assert len(lines) == 1
    assert not [r for r in alone.seen.records if r.getMessage().startswith(COMPARE_LINE)]

    def kinds(scan):
        return Counter((r.name, r.levelname) for r in scan.seen.records)

    assert kinds(both) - kinds(alone) == Counter({(compare.__name__, "WARNING"): 1})


# --- scans that fail ----------------------------------------------------------------


def _raise(*_args, **_kwargs):
    raise RuntimeError(f"{MARK['message']} {store_url(STORE_IDS[0])}?key={MARK['token']}")


class _Broken:
    """A workflow that raises when it runs."""

    async def ainvoke(self, _state):
        _raise()


@contextmanager
def _broken_connection():
    raise OSError(f"unable to open {MARK['storage']}/{STORE_IDS[0]}.db: {MARK['message']}")
    yield  # pragma: no cover


def _no_history(*_args, **_kwargs):
    raise RuntimeError(f"history row for {STORE_IDS[0]}: {MARK['message']}")


def _outside_storage(mp, work):
    """A download that lands outside the storage folder, which cleanup refuses to delete."""

    def download(_url):
        target = work / "store" / f"{MARK['file']}.zip"
        shutil.copyfile(work / "store" / "package.zip", target)
        return {"file_path": str(target), "file_hash": "unused"}

    mp.setattr(store_download, "download_from_store", download)


UNAVAILABLE = ("failed", SERVICE_UNAVAILABLE_MESSAGE)
NOT_DOWNLOADED = ("failed", DOWNLOAD_FAILED_MESSAGE)
COMPLETED = ("completed", None)

FAILURES = {
    # name: (route, package, patch(mp), what the user is shown: status and error)
    "not an archive": ("upload", not_an_archive(), None, NOT_DOWNLOADED),
    "unreadable manifest": ("upload", unreadable_manifest(), None, ("failed", ARCHIVE_UNREADABLE_MESSAGE)),
    "entry leaving its folder": ("upload", escaping_entry(), None, NOT_DOWNLOADED),
    "analyzer raises": (
        "upload",
        None,
        lambda mp: mp.setattr(PermissionsAnalyzer, "analyze", _raise),
        UNAVAILABLE,
    ),
    "governance raises": (
        "upload",
        None,
        lambda mp: mp.setattr(RulesEngine, "evaluate", _raise),
        UNAVAILABLE,
    ),
    "workflow raises": (
        "store",
        None,
        lambda mp: mp.setattr(main, "build_pipeline", lambda *a, **k: _Broken()),
        UNAVAILABLE,
    ),
    "storage fails": (
        "upload",
        None,
        lambda mp: mp.setattr(main.db, "get_connection", _broken_connection),
        COMPLETED,
    ),
    "history fails": (
        "upload",
        None,
        lambda mp: mp.setattr(main.db.scan_history, "record_scan", _no_history),
        COMPLETED,
    ),
    "store download fails": (
        "store",
        None,
        lambda mp: mp.setattr(store_download, "download_from_store", _raise),
        NOT_DOWNLOADED,
    ),
    "chrome-stats lookup fails": (
        "store",
        None,
        lambda mp: mp.setattr(ChromeStatsClient, "details", _raise),
        COMPLETED,
    ),
    "package outside the storage folder": ("store", None, "outside", COMPLETED),
}


@pytest.fixture(scope="module")
def failures(tmp_path_factory, stub) -> Dict[str, Scan]:
    done = {}
    for name, (route, package, patch, _) in FAILURES.items():
        work = tmp_path_factory.mktemp(name.replace(" ", "-"))
        with service(work, "langgraph", stub, package) as (api, mp, attempts):
            if patch == "outside":
                _outside_storage(mp, work)
            elif patch is not None:
                patch(mp)
            with watching() as seen:
                if route == "store":
                    scan_id = STORE_IDS[0]
                    api.post("/api/scan/trigger", json={"url": store_url(scan_id)}, headers=HEADERS)
                else:
                    response = upload(api, package if package is not None else marked_package())
                    scan_id = response.json()["extension_id"]
                shown = api.get(f"/api/scan/status/{scan_id}", headers=HEADERS).json()
                read_everything(api, scan_id)
        done[name] = Scan(
            seen, forbidden(work, stub, scan_id), shown.get("status"), attempts, shown.get("error")
        )
    return done


@pytest.mark.parametrize("name", list(FAILURES))
def test_a_failing_scan_writes_no_marker(failures, name):
    scan = failures[name]
    assert scan.leaks() == []
    assert scan.attempts == []


@pytest.mark.parametrize("name", list(FAILURES))
def test_a_failing_scan_shows_its_user_what_it_did_before(failures, name):
    """The status and the error a user is shown, as they were before log lines changed."""
    assert (failures[name].status, failures[name].error) == FAILURES[name][3]


@pytest.mark.parametrize(
    "name",
    [n for n, case in FAILURES.items() if callable(case[2]) and n != "storage fails"],
)
def test_a_failure_is_written_as_its_type_and_place(failures, name):
    seen = failures[name].seen
    said = [record.getMessage() for record in seen.records if record.levelno >= logging.WARNING]
    type_line = "\nRuntimeError\n" in seen.stderr
    assert any("RuntimeError" in line for line in said) or type_line, said
    if any(r.exc_info for r in seen.records if r.levelno >= logging.WARNING):
        assert "Traceback (most recent call last):" in seen.stderr and type_line


def test_a_storage_failure_is_written_as_its_type(failures):
    said = [r.getMessage() for r in failures["storage fails"].seen.records]
    assert any("OSError" in line for line in said), said


# --- side by side, and through the workflow alone -----------------------------------


def test_two_scans_side_by_side_write_no_marker(tmp_path, stub):
    with service(tmp_path, "compare", stub) as (_, _, attempts), watching() as seen:

        async def both():
            return await asyncio.gather(
                *(main.run_analysis_workflow(store_url(i), i) for i in STORE_IDS)
            )

        failed = asyncio.run(both())
        statuses = [main.scan_status.get(i) for i in STORE_IDS]
    assert failed == [None, None] and statuses == ["completed", "completed"]
    assert leaks(seen, forbidden(tmp_path, stub)) == []
    assert attempts == []
    said = [r.getMessage() for r in seen.records]
    assert sum(line.startswith(COMPARE_LINE) for line in said) == 2
    assert sum("[TIMELINE] scan_complete" in line for line in said) == 2


@pytest.mark.parametrize("mode", MODES)
def test_a_synchronous_workflow_run_writes_no_marker(mode, tmp_path, stub):
    package = tmp_path / MARK["storage"] / f"{MARK['upload']}.zip"
    package.parent.mkdir(parents=True)
    package.write_bytes(marked_package())
    initial = eb.initial_state("upload-id-c7d1e2", str(package), UPLOAD_SCAN)
    with service(tmp_path, mode, stub) as (_, _, attempts), watching() as seen:
        state = select.build_pipeline().invoke(initial)
    assert state["status"] in (WorkflowStatus.COMPLETED, "completed")
    assert leaks(seen, forbidden(tmp_path, stub, "upload-id-c7d1e2")) == []
    assert attempts == []


# --- settings ------------------------------------------------------------------------


def test_settings_that_name_nothing_known_are_not_repeated(monkeypatch):
    monkeypatch.setenv("SCAN_PIPELINE", MARK["setting"])
    monkeypatch.setenv("SCAN_FRESHNESS_CUTOFF", MARK["setting"])
    with watching() as seen:
        assert select.pipeline_mode() is PipelineMode.LANGGRAPH
        line = select.startup_line()
        assert main._get_scan_freshness_cutoff() is None
    assert MARK["setting"] not in line
    assert leaks(seen, [MARK["setting"]]) == []
    said = [r.getMessage() for r in seen.records]
    assert "SCAN_PIPELINE is not langgraph, typed or compare; using langgraph" in said
    assert any("SCAN_FRESHNESS_CUTOFF is not a valid time" in line for line in said)


# --- the check itself finds a marker wherever one is written -------------------------


def test_the_check_finds_a_marker_in_any_record_output_or_warning():
    """What this file relies on: a line that writes a marker is caught, at any level."""
    import warnings

    ours = logging.getLogger("extension_shield.workflow.nodes")
    library = logging.getLogger("a_library")
    planted = {
        "own debug record": lambda: ours.debug("planted %s", MARK["name"]),
        "own extra field": lambda: ours.info("planted", extra={"package": MARK["name"]}),
        "library warning": lambda: library.warning("planted %s", MARK["name"]),
        "print": lambda: print(f"planted {MARK['name']}"),
        "warning": lambda: warnings.warn(f"planted {MARK['name']}"),
    }
    for name, plant in planted.items():
        with watching() as seen:
            plant()
        assert leaks(seen, [MARK["name"]]), name

    with watching() as seen:
        library.debug("below the service's level %s", MARK["name"])
        try:
            raise RuntimeError(MARK["message"])
        except RuntimeError:
            ours.warning("an error", exc_info=True)
    assert leaks(seen, [MARK["name"], MARK["message"]]) == []
    assert "Traceback (most recent call last):" in seen.stderr


def test_a_refused_cleanup_is_written_as_its_type_and_place(failures):
    said = [r.getMessage() for r in failures["package outside the storage folder"].seen.records]
    assert any(line.startswith("Could not delete the package: ValueError at ") for line in said), said
