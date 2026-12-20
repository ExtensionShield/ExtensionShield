"""The typed coordinator keeps a scan's state as the LangGraph graph keeps it.

Each behavior is checked on both coordinators with the same made-up steps, so a
difference between them fails here before any real scan is compared. Two
programming errors no step makes are refused by the typed coordinator and
tolerated by the graph; those are checked on their own.
"""

import asyncio
import contextvars
import threading

import pytest

from extension_shield.pipeline.coordinator import STATE_KEYS, StepError, TypedPipeline
from extension_shield.pipeline.steps import ENTRY
from extension_shield.workflow.graph import build_graph
from extension_shield.workflow.node_types import END, Step

SECOND = "manifest_parser_node"
MARK = contextvars.ContextVar("mark", default="unset")


def _graph(steps):
    return build_graph(steps=steps)


def _typed(steps):
    return TypedPipeline(steps=steps)


BOTH = pytest.mark.parametrize("make", [_graph, _typed], ids=["langgraph", "typed"])


def _steps(seen):
    def first(state):
        seen.append(("first", dict(state)))
        state["status"] = "assigned, not returned"  # a top-level assignment is not kept
        if state.get("manifest_data") is not None:
            state["manifest_data"]["changed"] = "inside a value"  # kept
        return Step(goto=SECOND, update={"error": None, "not_a_state_field": 1})

    def second(state):
        seen.append(("second", dict(state)))
        return Step(goto=END, update={"end_time": "then"})

    return {ENTRY: first, SECOND: second}


@BOTH
def test_input_fields_outside_the_state_are_dropped(make):
    seen = []
    out = make(_steps(seen)).invoke({"workflow_id": "w", "extension_id": "not a field"})
    assert "extension_id" not in seen[0][1]
    assert "extension_id" not in out


@BOTH
def test_update_fields_outside_the_state_are_dropped(make):
    seen = []
    out = make(_steps(seen)).invoke({"workflow_id": "w"})
    assert "not_a_state_field" not in seen[1][1]
    assert "not_a_state_field" not in out


@BOTH
def test_a_top_level_assignment_is_not_kept_and_a_change_inside_a_value_is(make):
    seen = []
    out = make(_steps(seen)).invoke({"workflow_id": "w", "status": "pending", "manifest_data": {}})
    assert out["status"] == "pending"
    assert out["manifest_data"] == {"changed": "inside a value"}


@BOTH
def test_the_result_holds_the_fields_given_or_written_and_none_counts(make):
    seen = []
    out = make(_steps(seen)).invoke({"workflow_id": "w", "narration": None})
    assert out == {"workflow_id": "w", "narration": None, "error": None, "end_time": "then"}


@BOTH
def test_an_exception_from_a_step_reaches_the_caller(make):
    def broken(state):
        raise ValueError("boom")

    with pytest.raises(ValueError, match="boom"):
        make({ENTRY: broken}).invoke({"workflow_id": "w"})


@BOTH
def test_an_update_of_none_writes_nothing(make):
    def only(state):
        return Step(goto=END)

    assert make({ENTRY: only}).invoke({"workflow_id": "w"}) == {"workflow_id": "w"}


@BOTH
def test_sync_runs_steps_in_the_callers_thread(make):
    threads = []

    def only(state):
        threads.append(threading.current_thread())
        return Step(goto=END)

    make({ENTRY: only}).invoke({"workflow_id": "w"})
    assert threads == [threading.current_thread()]


@BOTH
def test_async_runs_steps_in_another_thread_with_a_copy_of_the_callers_context(make):
    seen = []

    def first(state):
        seen.append((threading.current_thread(), MARK.get()))
        MARK.set("set by the step")
        return Step(goto=SECOND)

    def second(state):
        seen.append((threading.current_thread(), MARK.get()))
        return Step(goto=END)

    async def scan():
        MARK.set("set by the caller")
        out = await make({ENTRY: first, SECOND: second}).ainvoke({"workflow_id": "w"})
        return out, MARK.get()

    out, after = asyncio.run(scan())
    assert out == {"workflow_id": "w"}
    assert [mark for _, mark in seen] == ["set by the caller", "set by the caller"]
    assert after == "set by the caller"
    assert all(thread is not threading.main_thread() for thread, _ in seen)


def test_the_state_fields_are_the_workflow_state():
    assert "chrome_extension_path" in STATE_KEYS and "evidence_record" in STATE_KEYS
    assert "extension_id" not in STATE_KEYS


def test_the_typed_coordinator_lists_the_steps_it_ran():
    seen = []
    scan = TypedPipeline(steps=_steps(seen)).run({"workflow_id": "w"})
    assert [(call.name, call.goto, call.changed) for call in scan.steps] == [
        (ENTRY, SECOND, ("error",)),
        (SECOND, END, ("end_time",)),
    ]


def test_a_step_that_does_not_exist_is_refused():
    def lost(state):
        return Step(goto="no_such_step")

    with pytest.raises(StepError, match="no step is named"):
        TypedPipeline(steps={ENTRY: lost}).invoke({})


def test_a_step_that_would_run_twice_is_refused():
    def again(state):
        return Step(goto=ENTRY)

    with pytest.raises(StepError, match="second time"):
        TypedPipeline(steps={ENTRY: again}).invoke({})


def test_a_step_that_returns_something_else_is_refused():
    def plain(state):
        return {"error": None}

    with pytest.raises(StepError, match="not a Step"):
        TypedPipeline(steps={ENTRY: plain}).invoke({})
