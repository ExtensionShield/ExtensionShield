"""The store listing is looked up before the decision, never by the decision step.

The store page step reads the listing first. A store scan whose read failed,
and that no other source gave details for, gets one more read from the lookup
step (workflow/nodes.py): the read the decision step made itself before it
moved there (ADR 0007 §4.8). The decision step reads only the scan state, and
replay reads no store page. An upload, a local file and a bare extension id are
never looked up. A read that finds no page, fails or times out gives a listing
marked failed, as before. Compare mode gives the typed run the graph's lookup
and runs the decision step on both paths.
"""

import copy
import json
import sys
from contextlib import ExitStack, contextmanager
from unittest import mock

import pytest
import requests

from extension_shield.core import store_page
from extension_shield.governance import evidence_record
from extension_shield.governance.store_listing_extractor import FETCH_FAILED
from extension_shield.pipeline import compare
from extension_shield.pipeline.compare import ComparePipeline, differences, path_differences
from extension_shield.pipeline.coordinator import TypedPipeline
from extension_shield.pipeline.steps import STEPS
from extension_shield.workflow import node_types as step
from extension_shield.workflow import nodes
from extension_shield.workflow.governance_nodes import governance_node
from extension_shield.workflow.graph import build_graph
from scripts.scoring import evidence_bundles as eb
from tests.pipeline.helpers import STORE_ID, as_text, initial_state, scanning
from tests.provider_stub import outside_network_refused

STORE_URL = eb.STORE_URL.format(STORE_ID)

# A store page as the parser reads it: a title, and a privacy section that
# declares two kinds of data and links its policy.
PAGE = (
    "<html><body><h1>Sample Listing</h1>"
    "<div><div><h2>Privacy</h2></div>"
    "<p>The developer has disclosed that it will collect the following data:</p>"
    "<p>Personally identifiable information</p><p>Location</p>"
    '<a href="https://example.com/privacy">Privacy policy</a>'
    "</div></body></html>"
)

STEP_NAMES = {run.__name__ for run in STEPS.values()}


def _calling_step():
    """The scan step that is running, from the call stack."""
    frame = sys._getframe(1)  # pylint: disable=protected-access
    while frame is not None:
        if frame.f_code.co_name in STEP_NAMES:
            return frame.f_code.co_name
        frame = frame.f_back
    return None


class Pages:
    """The store page, answered from a list: one entry for each read, None when there is no page."""

    def __init__(self, *answers):
        self.answers = list(answers)
        self.reads = []

    def __call__(self, url):
        self.reads.append((url, _calling_step()))
        return self.answers.pop(0) if self.answers else None

    @property
    def readers(self):
        return [reader for _, reader in self.reads]


@contextmanager
def store_reads_refused():
    """List and refuse every read of the store page, at each level, and the network.

    Yields the refused reads and the refused connections. A read is listed before
    it is refused, so one whose error a caller catches is still counted.
    """
    reads = []

    def refused(name):
        def read(*args, **kwargs):
            reads.append(name)
            raise AssertionError("the store page was read")

        return read

    with ExitStack() as stack:
        for name in ("read_listing", "fetch_listing_page", "safe_get"):
            stack.enter_context(mock.patch.object(store_page, name, refused(name)))
        attempts = stack.enter_context(outside_network_refused())
        yield reads, attempts


def _decision_state(path=STORE_URL, metadata=None, **more):
    """A state as the decision step receives it: a store scan with one code match."""
    return {
        "workflow_id": STORE_ID,
        "chrome_extension_path": path,
        "manifest_data": {
            "name": "Lookup Test",
            "version": "1.0.0",
            "manifest_version": 3,
            "permissions": ["storage", "tabs"],
            "background": {"service_worker": "background.js"},
        },
        "analysis_results": {
            "permissions_analysis": {"permissions": ["storage", "tabs"], "permissions_details": {}},
            "javascript_analysis": {
                "sast_findings": {
                    "background.js": [
                        {
                            "check_id": "eval-usage",
                            "path": "background.js",
                            "start": {"line": 10},
                            "extra": {"severity": "ERROR"},
                        }
                    ]
                },
                "total_findings": 1,
            },
            "entropy_analysis": {},
        },
        "extension_metadata": metadata,
        "extracted_files": ["manifest.json", "background.js"],
        "extension_dir": "/tmp/lookup_test",
        **more,
    }


def _looked_up(answer):
    """What the lookup step writes when the store page gives ``answer``."""
    with mock.patch.object(store_page, "fetch_listing_page", Pages(answer)):
        return nodes.listing_lookup_node(_decision_state()).update["listing_lookup"]


# --- when the lookup reads ----------------------------------------------------------


@pytest.mark.parametrize(
    "path, metadata, reads",
    [
        (STORE_URL, None, 1),
        (STORE_URL, {}, 1),
        (STORE_URL, {"title": "Read by the store page step"}, 0),
        ("/storage/sample-upload_sample.zip", None, 0),
        ("/packages/local.crx", None, 0),
        (STORE_ID, None, 0),
        ("https://chrome.google.com/webstore/detail/_/" + STORE_ID, None, 0),
        (None, None, 0),
    ],
    ids=[
        "store page not read",
        "store page read as empty",
        "store page read",
        "upload",
        "local file",
        "bare id",
        "older store address",
        "no path",
    ],
)
def test_only_a_store_scan_the_store_page_step_could_not_read_is_looked_up(path, metadata, reads):
    """The cases in which the decision step read the page itself before."""
    pages = Pages(PAGE)
    state = _decision_state(path=path, metadata=metadata)
    with (
        mock.patch.object(store_page, "fetch_listing_page", pages),
        outside_network_refused() as attempts,
    ):
        result = nodes.listing_lookup_node(state)

    assert result.goto == step.GOVERNANCE_NODE
    assert len(pages.reads) == reads
    assert (result.update is not None) == bool(reads)
    if reads:
        assert pages.reads == [(path, "listing_lookup_node")]
    assert attempts == []


# --- what a lookup gives ------------------------------------------------------------


def test_a_lookup_that_reads_the_page_gives_its_listing():
    listing = _looked_up(PAGE)

    assert listing["extraction"]["status"] == "ok"
    assert listing["extraction"]["reason"] == "Successfully extracted from Chrome Web Store"
    assert {"pii", "location"} <= set(listing["declared_data_categories"])
    assert listing["privacy_policy_url"] == "https://example.com/privacy"


class _NotFound:
    status_code = 404
    text = "<html>Not found</html>"

    def raise_for_status(self):
        raise requests.HTTPError("404 Client Error: Not Found")


def _no_page(*args, **kwargs):
    return _NotFound()


def _connection_fails(*args, **kwargs):
    raise requests.ConnectionError("connection refused")


def _times_out(*args, **kwargs):
    raise requests.Timeout("read timed out")


@pytest.mark.parametrize(
    "answer",
    [_no_page, _connection_fails, _times_out],
    ids=["no page", "connection fails", "times out"],
)
def test_a_lookup_that_cannot_read_the_page_gives_a_failed_listing(answer):
    """The listing says it could not be read, in the words a failed read always used."""
    calls = []

    def request(*args, **kwargs):
        calls.append(kwargs)
        return answer(*args, **kwargs)

    with mock.patch.object(store_page, "safe_get", request), outside_network_refused() as attempts:
        result = nodes.listing_lookup_node(_decision_state())

    listing = result.update["listing_lookup"]
    assert listing["extraction"]["status"] == "failed"
    assert listing["extraction"]["reason"] == FETCH_FAILED == "Failed to fetch CWS page"
    assert listing["declared_data_categories"] == []
    # One request, with the store page's own time limit: the lookup adds no deadline.
    assert len(calls) == 1 and calls[0]["timeout"] == 10
    assert attempts == []


def test_an_error_inside_the_read_gives_a_failed_listing_with_its_text():
    def broken(url):
        raise RuntimeError("the page could not be parsed")

    with mock.patch.object(store_page, "read_listing", broken):
        result = nodes.listing_lookup_node(_decision_state())

    extraction = result.update["listing_lookup"]["extraction"]
    assert (extraction["status"], extraction["reason"]) == (
        "failed",
        "the page could not be parsed",
    )


# --- the decision step reads the state only ---------------------------------------


@pytest.mark.parametrize("answer", [PAGE, None], ids=["page read", "page not read"])
def test_the_decision_step_decides_from_the_lookup_and_reads_no_page(answer):
    looked_up = _looked_up(answer)
    state = _decision_state(listing_lookup=copy.deepcopy(looked_up))

    with store_reads_refused() as (reads, attempts):
        update = governance_node(state).update

    assert update["governance_verdict"] in {"ALLOW", "NEEDS_REVIEW", "BLOCK"}
    # The very listing the lookup read, its read time included.
    assert update["governance_bundle"]["store_listing"] == looked_up
    assert reads == [] and attempts == []


@pytest.mark.parametrize(
    "path, metadata, status",
    [
        (STORE_URL, None, "failed"),
        (STORE_URL, {"title": "Read by the store page step"}, "ok"),
        ("/storage/sample-upload_sample.zip", None, "skipped"),
    ],
    ids=["store scan, no lookup", "store scan, listing read", "upload"],
)
def test_the_decision_step_reads_no_page_on_any_route(path, metadata, status):
    """With no lookup in the state, a store scan's listing is one that could not be read."""
    with store_reads_refused() as (reads, attempts):
        update = governance_node(_decision_state(path=path, metadata=metadata)).update

    listing = update["governance_bundle"]["store_listing"]
    assert listing["extraction"]["status"] == status
    if status == "failed":
        assert listing["extraction"]["reason"] == FETCH_FAILED
    assert reads == [] and attempts == []


# --- whole scans --------------------------------------------------------------------

# Answers of the store page, in order → reads, the steps that read, the listing's status.
CONDITIONS = {
    "page read by the store page step": ((PAGE,), ["extension_metadata_node"], "ok"),
    "both reads fail": ((), ["extension_metadata_node", "listing_lookup_node"], "failed"),
    "second read succeeds": (
        (None, PAGE),
        ["extension_metadata_node", "listing_lookup_node"],
        "ok",
    ),
}


def _scan(make, work, route, data, pages):
    initial = initial_state(work, route, data)
    with scanning(work) as attempts, mock.patch.object(store_page, "fetch_listing_page", pages):
        state = make().invoke(initial)
    return state, attempts


@pytest.mark.parametrize("condition", list(CONDITIONS))
def test_a_store_scan_reads_the_page_where_it_did_and_both_coordinators_agree(
    condition, tmp_path, package_bytes
):
    answers, readers, status = CONDITIONS[condition]
    old_pages, new_pages = Pages(*answers), Pages(*answers)
    old, old_attempts = _scan(build_graph, tmp_path / "old", "store", package_bytes, old_pages)
    new, new_attempts = _scan(TypedPipeline, tmp_path / "new", "store", package_bytes, new_pages)

    assert old["status"] == "completed", old.get("error")
    assert old_pages.readers == new_pages.readers == readers
    listing = old["governance_bundle"]["store_listing"]
    assert listing["extraction"]["status"] == status
    if "listing_lookup_node" in readers:
        # The decision used exactly what the lookup read.
        assert old["listing_lookup"] == listing
    else:
        assert "listing_lookup" not in old
    assert path_differences(as_text(old, tmp_path / "old"), as_text(new, tmp_path / "new")) == []
    assert old_attempts == new_attempts == []


@pytest.mark.parametrize("condition", list(CONDITIONS))
def test_compare_mode_decides_on_both_paths_and_reads_no_more_than_the_graph(
    condition, tmp_path, package_bytes
):
    answers, readers, status = CONDITIONS[condition]
    pipeline = ComparePipeline()
    pages, alone_pages = Pages(*answers), Pages(*answers)
    served, attempts = _scan(lambda: pipeline, tmp_path / "compare", "store", package_bytes, pages)
    alone, _ = _scan(build_graph, tmp_path / "graph", "store", package_bytes, alone_pages)

    comparison = pipeline.last
    assert comparison.same, compare.summary(comparison)
    # No read the graph alone does not make: the typed run is given the lookup's answer.
    assert pages.readers == alone_pages.readers == readers
    assert step.LISTING_LOOKUP_NODE in comparison.replayed
    assert step.GOVERNANCE_NODE in comparison.rerun
    assert served["governance_bundle"]["store_listing"]["extraction"]["status"] == status
    assert (
        differences(as_text(served, tmp_path / "compare"), as_text(alone, tmp_path / "graph")) == []
    )
    assert attempts == []


@pytest.mark.parametrize("make", [build_graph, TypedPipeline, ComparePipeline])
def test_an_upload_is_never_looked_up(make, tmp_path, package_bytes):
    pages = Pages(PAGE)
    state, attempts = _scan(make, tmp_path, "upload", package_bytes, pages)

    assert state["status"] == "completed", state.get("error")
    assert pages.reads == []
    assert "listing_lookup" not in state
    assert state["governance_bundle"]["store_listing"]["extraction"]["status"] == "skipped"
    assert attempts == []


def test_replay_reads_no_store_page(tmp_path, package_bytes):
    """A scan decided from a looked-up listing replays from its record and its bundle alone."""
    state, _ = _scan(build_graph, tmp_path, "store", package_bytes, Pages(None, PAGE))
    record = state["evidence_record"]
    bundle = json.loads(
        json.dumps(
            {
                "bundle_format": eb.BUNDLE_FORMAT,
                "extension_id": STORE_ID,
                "manifest": state["manifest_data"],
                "governance_bundle": state["governance_bundle"],
                "shadow_decisions": state["shadow_decisions"],
            },
            default=str,
        )
    )

    with store_reads_refused() as (reads, attempts):
        assert evidence_record.replay_differences(record) == []
        assert eb.compare(eb.stored_view(bundle), eb.replay_record(bundle)) == []
    assert reads == [] and attempts == []
