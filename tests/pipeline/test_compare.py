"""Compare mode serves LangGraph's scan and checks the typed coordinator against it.

It must serve exactly what the graph alone serves, ask nothing outside the
scan a second time, find no difference when there is none, and report one
when there is. A failure of the typed run is logged and the scan is still
served.
"""

import asyncio
import json
import logging
from unittest import mock

from extension_shield.core import store_download, store_page
from extension_shield.pipeline import compare
from extension_shield.pipeline.compare import (
    REPLAYED,
    VOLATILE,
    ComparePipeline,
    differences,
)
from extension_shield.pipeline.coordinator import TypedPipeline
from extension_shield.pipeline.steps import STEPS
from extension_shield.pipeline.types import Failure
from extension_shield.workflow import node_types as step
from extension_shield.workflow.graph import build_graph
from extension_shield.workflow.node_types import Step
from tests.pipeline.helpers import as_text, initial_state, scanning
from tests.provider_stub import ProviderStub

RERUN = [
    step.EXTENSION_PATH_ROUTING_NODE,
    step.MANIFEST_PARSER_NODE,
    step.PRIVACY_COMPLIANCE_NODE,
]


def _compare(work, route, data, steps=None, provider=None):
    pipeline = ComparePipeline(steps=steps)
    initial = initial_state(work, route, data)
    with scanning(work, provider=provider) as attempts:
        served = asyncio.run(pipeline.ainvoke(initial))
    return served, pipeline.last, attempts


def _graph(work, route, data, provider=None):
    initial = initial_state(work, route, data)
    with scanning(work, provider=provider) as attempts:
        return asyncio.run(build_graph().ainvoke(initial)), attempts


def _counting(target, name, counts):
    real = getattr(target, name)

    def counted(*args, **kwargs):
        counts[name] = counts.get(name, 0) + 1
        return real(*args, **kwargs)

    return counted


def test_compare_mode_serves_the_graphs_scan_and_finds_no_difference(tmp_path, package_bytes):
    served, comparison, attempts = _compare(tmp_path / "compare", "upload", package_bytes)
    alone, _ = _graph(tmp_path / "graph", "upload", package_bytes)

    assert comparison.same, compare.summary(comparison)
    assert comparison.old_steps == comparison.new_steps
    assert comparison.rerun == RERUN + [step.GOVERNANCE_NODE]
    assert set(comparison.replayed) == set(comparison.old_steps) - set(comparison.rerun)
    assert set(comparison.replayed) <= REPLAYED
    assert attempts == []
    assert (
        differences(as_text(served, tmp_path / "compare"), as_text(alone, tmp_path / "graph")) == []
    )


def _store_reads(work, data, run):
    """How often a store scan run by ``run`` reads the listing page and downloads the package."""
    counts = {}
    initial = initial_state(work, "store", data)
    with scanning(work) as attempts:
        with (
            mock.patch.object(
                store_page,
                "fetch_listing_page",
                _counting(store_page, "fetch_listing_page", counts),
            ),
            mock.patch.object(
                store_download,
                "download_from_store",
                _counting(store_download, "download_from_store", counts),
            ),
        ):
            asyncio.run(run.ainvoke(initial))
    return counts, attempts


def test_a_store_scan_reads_the_store_and_downloads_no_more_than_the_graph(tmp_path, package_bytes):
    """The store page cannot be read here, so the lookup reads it a second time."""
    pipeline = ComparePipeline()
    in_compare, attempts = _store_reads(tmp_path / "compare", package_bytes, pipeline)
    alone, _ = _store_reads(tmp_path / "graph", package_bytes, build_graph())

    assert pipeline.last.same, compare.summary(pipeline.last)
    assert in_compare == alone
    assert alone == {"download_from_store": 1, "fetch_listing_page": 2}
    # The lookup's answer is the graph's; the decision step runs again on the typed path.
    assert step.LISTING_LOOKUP_NODE in pipeline.last.replayed
    assert step.GOVERNANCE_NODE in pipeline.last.rerun
    assert attempts == []


def test_compare_mode_asks_a_model_no_more_than_the_graph(tmp_path, package_bytes):
    """Narration is the graph's alone: an upload asks none, a store scan asks as the graph does."""
    asked = {}
    for route in ("upload", "store"):
        for how in ("graph", "compare"):
            with ProviderStub("{}") as provider:
                work = tmp_path / f"{route}-{how}"
                if how == "graph":
                    _graph(work, route, package_bytes, provider=provider)
                else:
                    _compare(work, route, package_bytes, provider=provider)
                asked[route, how] = len(provider.requests)
    assert asked["upload", "graph"] == asked["upload", "compare"] == 0
    assert asked["store", "compare"] == asked["store", "graph"] > 0


def test_the_typed_path_asks_a_model_only_where_the_graph_does(tmp_path, package_bytes):
    """On the typed path too, an upload asks no model and a store scan asks as the graph does."""
    asked = {}
    for route in ("upload", "store"):
        for how in ("graph", "typed"):
            with ProviderStub("{}") as provider:
                work = tmp_path / f"{route}-{how}"
                if how == "graph":
                    _graph(work, route, package_bytes, provider=provider)
                else:
                    with scanning(work, provider=provider) as attempts:
                        asyncio.run(
                            TypedPipeline().ainvoke(initial_state(work, route, package_bytes))
                        )
                    assert attempts == []
                asked[route, how] = len(provider.requests)
    assert asked["upload", "graph"] == asked["upload", "typed"] == 0
    assert asked["store", "typed"] == asked["store", "graph"] > 0


def test_a_different_decision_in_the_typed_run_is_reported_and_not_served(tmp_path, package_bytes):
    calls = []
    real = STEPS[step.GOVERNANCE_NODE]

    def decides_twice(state):
        result = real(state)
        calls.append(result.update["governance_verdict"])
        if len(calls) == 2:  # the typed run's call
            return Step(result.goto, {**result.update, "governance_verdict": "CHANGED"})
        return result

    steps = {**STEPS, step.GOVERNANCE_NODE: decides_twice}
    served, comparison, _ = _compare(tmp_path, "upload", package_bytes, steps=steps)

    assert served["governance_verdict"] == calls[0] != "CHANGED"
    assert not comparison.same
    where = {d.where for d in comparison.differences}
    assert f"{step.GOVERNANCE_NODE}.update.governance_verdict" in where
    assert "final.governance_verdict" in where


def test_a_failing_typed_run_is_logged_and_the_scan_is_served(tmp_path, package_bytes, caplog):
    calls = []
    real = STEPS[step.MANIFEST_PARSER_NODE]

    def fails_second_time(state):
        calls.append(1)
        if len(calls) == 2:
            raise RuntimeError("typed run broke")
        return real(state)

    steps = {**STEPS, step.MANIFEST_PARSER_NODE: fails_second_time}
    with caplog.at_level(logging.INFO, logger=compare.__name__):
        served, comparison, _ = _compare(tmp_path, "upload", package_bytes, steps=steps)

    assert served["status"] == "completed"
    assert comparison.error == Failure("RuntimeError", step.MANIFEST_PARSER_NODE)
    assert not comparison.same
    line = next(r.getMessage() for r in caplog.records if "[PIPELINE_COMPARE]" in r.getMessage())
    logged = json.loads(line.split("[PIPELINE_COMPARE] ", 1)[1])
    assert logged["typed"]["error"] == {"type": "RuntimeError", "step": step.MANIFEST_PARSER_NODE}
    assert logged["typed"]["outcome"] == "failed" and logged["same"] is False
    assert "typed run broke" not in line


def test_the_logged_line_names_places_not_values(tmp_path, package_bytes, caplog):
    real = STEPS[step.GOVERNANCE_NODE]
    calls = []

    def decides_twice(state):
        result = real(state)
        calls.append(1)
        if len(calls) == 2:
            return Step(result.goto, {**result.update, "governance_verdict": "SECRET-VALUE"})
        return result

    with caplog.at_level(logging.INFO, logger=compare.__name__):
        _compare(
            tmp_path, "upload", package_bytes, steps={**STEPS, step.GOVERNANCE_NODE: decides_twice}
        )
    text = "\n".join(
        r.getMessage() for r in caplog.records if "[PIPELINE_COMPARE]" in r.getMessage()
    )
    assert "governance_verdict" in text and "SECRET-VALUE" not in text


def test_the_lookup_is_replayed_and_the_decision_step_never_is():
    assert step.LISTING_LOOKUP_NODE in REPLAYED
    assert step.GOVERNANCE_NODE not in REPLAYED


# --- the comparison itself ---------------------------------------------------------


def test_volatile_fields_are_left_out_and_nothing_else():
    old = {"start_time": "a", "evidence_record": {"scan": {"as_of": "a", "scan_id": "s"}}}
    new = {"start_time": "b", "evidence_record": {"scan": {"as_of": "b", "scan_id": "t"}}}
    assert [d.where for d in differences(old, new)] == ["evidence_record.scan.scan_id"]


def test_a_star_stands_for_one_key_or_item():
    old = {"analyzer_runs": [{"duration_ms": 1, "outcome": "match"}]}
    new = {"analyzer_runs": [{"duration_ms": 2, "outcome": "error"}]}
    assert [d.where for d in differences(old, new)] == ["analyzer_runs.0.outcome"]


def test_types_lengths_and_missing_keys_count():
    assert [d.where for d in differences({"a": 1}, {"a": True})] == ["a"]
    assert [d.where for d in differences({"a": 1}, {"a": 1.0})] == ["a"]
    assert [d.where for d in differences({"a": [1, 2]}, {"a": [1]})] == ["a.length"]
    assert [d.where for d in differences({"a": 1}, {})] == ["a"]
    assert [d.where for d in differences({}, {"b": None})] == ["b"]


def test_the_volatile_list_names_only_clock_fields():
    clock = ("time", "_at", "as_of", "duration_ms", "late", "timestamp", "hashes.record")
    assert all(any(mark in field for mark in clock) for field in VOLATILE)


def test_the_sync_call_compares_as_the_async_one(tmp_path, package_bytes):
    pipeline = ComparePipeline()
    work = tmp_path / "sync"
    initial = initial_state(work, "upload", package_bytes)
    with scanning(work) as attempts:
        served = pipeline.invoke(initial)
    assert pipeline.last.same, compare.summary(pipeline.last)
    assert served["status"] == "completed" and attempts == []


def test_a_state_that_cannot_be_copied_is_reported_and_the_scan_is_served(tmp_path, package_bytes):
    class Uncopyable:
        def __deepcopy__(self, memo):
            raise TypeError("no copies")

    real = STEPS[step.MANIFEST_PARSER_NODE]

    def adds_uncopyable(state):
        result = real(state)
        return Step(result.goto, {**result.update, "error": Uncopyable()})

    served, comparison, _ = _compare(
        tmp_path,
        "upload",
        package_bytes,
        steps={**STEPS, step.MANIFEST_PARSER_NODE: adds_uncopyable},
    )
    assert comparison.error == Failure("TypeError", step.MANIFEST_PARSER_NODE)
    assert comparison.typed_outcome == "failed" and not comparison.same
    assert served["governance_verdict"] in {"ALLOW", "NEEDS_REVIEW", "BLOCK"}
