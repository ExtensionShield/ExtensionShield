"""Compare mode: LangGraph serves the scan, and the typed coordinator is checked against it.

The LangGraph graph runs the scan as it always has, and its final state is what
the scan returns. Each step it runs is recorded: a copy of the state it was
given and of the Step it returned. The typed coordinator then runs the same
scan from the same initial state, on the same unpacked files, in lockstep:

* every step is first checked to have been given the same state the graph gave
  it, apart from the fields in ``VOLATILE``;
* a step that reaches outside the scan's own state is not run again. It reads
  the store, downloads or unpacks a package, asks chrome-stats.com or a model,
  or deletes a file (``REPLAYED``). The typed run is given the graph's answer
  instead, so compare mode makes no second request and writes or deletes
  nothing. Cleanup's answer is the graph's apart from the evidence record: the
  typed run seals its own from its own state, as cleanup seals it, in its own
  name, and no record is copied from the graph;
* every other step (routing, the manifest, privacy and the decision) runs
  again, and its Step is checked against the graph's.

The two final states are then compared, and the two records by one more rule
(``record_differences``): each is version 1.1, whole on its own, and names the
path that wrote it, the graph's ``langgraph`` and the typed run's ``typed``.

One line is logged at WARNING for each scan (``[PIPELINE_COMPARE]``, see
``summary``). It holds how each path ended, the steps, the places that differ
with every name other than the state's, a step's or the record's written as
``*``, an error's type and the step it came from, the times, and three values
that name records: the hash of the graph's record, and the hash and the time of
the typed run's record, from which that record can be rebuilt offline from the
stored one. It holds no value of the scan, no id, no path and no error message.
The log records the typed run's own steps emit, a second copy of the graph's,
are kept out (``_TypedRunLogs``) and counted in the line by level. The times
split the scan's wall time: the graph's run and the typed run, each without the
comparison's own work, and that work (the recorder's copies and every check).
Nothing is stored, and nothing the scan returns changes: a failure of the typed
run, or of the comparison's own work (``compare_error``), is in the line and the
graph's result is served. The only exception compare mode raises is the graph's
own. The analyzers are not run a second time here; that is what the offline
comparisons do (docs/scoring/2026-12-typed-pipeline-compare.md).
"""

import contextvars
import copy
import json
import logging
import re
import time
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

from extension_shield.governance import evidence_record
from extension_shield.pipeline.coordinator import STATE_KEYS, TypedPipeline
from extension_shield.pipeline.steps import STEPS, StepFunction
from extension_shield.pipeline.types import Comparison, Difference, Failure
from extension_shield.workflow import node_types as step
from extension_shield.workflow import nodes
from extension_shield.workflow.node_types import Step

logger = logging.getLogger(__name__)

# Fields that differ between two runs of the same scan: clocks and durations,
# and what is worked out from them. ``*`` stands for any one key or list item.
# Every other field must be equal.
VOLATILE: Tuple[str, ...] = (
    "start_time",
    "end_time",
    "analyzer_runs.*.duration_ms",
    "analyzer_runs.*.late",
    "evidence_record.scan.as_of",
    # Covers ``scan.as_of``; the content hash, which leaves it out, is compared.
    "evidence_record.hashes.record",
    "evidence_record.runs.*.duration_ms",
    "evidence_record.runs.*.late",
    "governance_bundle.facts.created_at",
    "governance_bundle.signal_pack.created_at",
    "governance_bundle.signal_pack.evidence.*.timestamp",
    "governance_bundle.evidence_index.evidence.*.created_at",
    "governance_bundle.report.created_at",
    "governance_bundle.report.rule_results.*.triggered_at",
    "governance_bundle.rule_results.rule_results.*.triggered_at",
    "governance_bundle.store_listing.extraction.extracted_at",
    "listing_lookup.extraction.extracted_at",
    "governance_report.created_at",
    "governance_report.rule_results.*.triggered_at",
)

# Steps that reach outside the scan's own state, whatever the scan: the typed
# run is given the graph's answer. The decision step reads only the state, so it
# always runs again.
REPLAYED = frozenset(
    {
        step.EXTENSION_METADATA_NODE,  # the store page and chrome-stats.com
        step.CHROMESTATS_DOWNLOADER_NODE,  # a download from chrome-stats.com
        step.EXTENSION_DOWNLOADER_NODE,  # a store download, or unpacking a package
        step.EXTENSION_ANALYZER_NODE,  # chrome-stats.com, from one of the analyzers
        step.LISTING_LOOKUP_NODE,  # the store page, for a store scan that has no listing
        step.NARRATION_NODE,  # a model
        step.CLEANUP_NODE,  # deletes the downloaded package
    }
)
MAX_LOGGED = 20


# --- comparing two values -------------------------------------------------------


def _volatile(where: List[str], patterns: Iterable[str]) -> bool:
    for pattern in patterns:
        parts = pattern.split(".")
        if len(parts) == len(where) and all(p in ("*", w) for p, w in zip(parts, where)):
            return True
    return False


def differences(
    old: Any, new: Any, volatile: Iterable[str] = VOLATILE, where: str = ""
) -> List[Difference]:
    """Every place ``old`` and ``new`` differ, outside the ``volatile`` fields.

    Dictionaries are compared key by key and lists item by item, in order.
    Anything else is compared with ``==`` and must be of the same type. The
    ``volatile`` patterns are matched against paths from ``old`` and ``new``;
    ``where`` is put in front of each reported path.
    """
    patterns = tuple(volatile)
    out: List[Difference] = []

    def report(path: List[str], a: Any, b: Any) -> None:
        out.append(Difference(".".join([where, *path] if where else path), a, b))

    def walk(a: Any, b: Any, path: List[str]) -> None:
        if path and _volatile(path, patterns):
            return
        if isinstance(a, dict) and isinstance(b, dict):
            for key in sorted(set(a) | set(b), key=str):
                if key not in a or key not in b:
                    if not _volatile(path + [str(key)], patterns):
                        report(path + [str(key)], a.get(key), b.get(key))
                    continue
                walk(a[key], b[key], path + [str(key)])
        elif isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)):
            if len(a) != len(b):
                report(path + ["length"], len(a), len(b))
            for index, (x, y) in enumerate(zip(a, b)):
                walk(x, y, path + [str(index)])
        elif type(a) is not type(b) or a != b:
            report(path, a, b)

    walk(old, new, [])
    return out


# --- the two records ------------------------------------------------------------


def record_differences(
    served_record: Any, typed_record: Any, where: str = "record"
) -> List[Difference]:
    """The record rule: each sealed record is the current version, whole, and names its own path.

    The graph's record must name ``langgraph`` and the typed run's ``typed``, so
    a value that is missing, unknown, swapped or the same on both is a
    difference. Each record's hashes must hold for that record on its own. A
    path that sealed no record is left to the comparison of the final states.
    """
    out: List[Difference] = []
    for side, record, coordinator in (
        ("served", served_record, evidence_record.LANGGRAPH),
        ("typed", typed_record, evidence_record.TYPED),
    ):
        if record is None:
            continue
        place = f"{where}.{side}"
        if not isinstance(record, dict):
            out.append(Difference(f"{place}.whole", type(record).__name__, "record"))
            continue
        version = record.get("record_version")
        if version != evidence_record.RECORD_VERSION:
            out.append(Difference(f"{place}.version", version, evidence_record.RECORD_VERSION))
        named = evidence_record.coordinator_of(record)
        if named != coordinator:
            out.append(Difference(f"{place}.coordinator", named, coordinator))
        wrong = evidence_record.problems(record)
        if wrong:
            out.append(Difference(f"{place}.whole", wrong, []))
    return out


def path_differences(served: Any, typed: Any, where: str = "final") -> List[Difference]:
    """Every difference between the graph's final state and the typed run's.

    As ``differences``, except for the evidence record's ``scan.coordinator``,
    which names the path that wrote the record and so must differ: the record
    rule checks it instead (``record_differences``).
    """
    named = ".".join(filter(None, (where, "evidence_record", "scan", "coordinator")))
    out = [d for d in differences(served, typed, where=where) if d.where != named]
    if isinstance(served, dict) and isinstance(typed, dict):
        out.extend(record_differences(served.get("evidence_record"), typed.get("evidence_record")))
    return out


# --- what the line holds ----------------------------------------------------------

STEP_NAMES = frozenset(STEPS)
# The comparison's own words in a difference's place.
_PLACE_WORDS = frozenset(
    {"input", "goto", "update", "final", "length"}
    | {"record", "served", "typed", "version", "coordinator", "whole"}
)
# The names a logged place may hold (ADR 0007 §4.6): the state's fields, the step
# names, the evidence record's field names and the comparison's own words. Any
# other part of a place, such as a file path, a permission or a manifest key, is
# written as *, and a list position as #.
LOGGED_NAMES = frozenset(STATE_KEYS) | STEP_NAMES | evidence_record.FIELD_NAMES | _PLACE_WORDS
OUTCOMES = ("decided", "no_decision", "failed", "not_run")
LEVELS = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")
VERDICTS = ("ALLOW", "NEEDS_REVIEW", "BLOCK")
_TYPE_NAME = re.compile(r"[A-Za-z0-9_.]{1,64}")
_RECORD_HASH = re.compile(r"[0-9a-f]{64}")
_AS_OF = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\+00:00")


def masked(where: str) -> str:
    """A difference's place as the line holds it: known names, # for a position, * for the rest."""
    return ".".join(
        "#" if part.isdigit() else part if part in LOGGED_NAMES else "*"
        for part in where.split(".")
    )


def _step_name(name: Any) -> str:
    return name if name in STEP_NAMES else "other"


def failure(exc: BaseException, step_name: Any) -> Failure:
    """``exc`` as the line holds it: its type's name if it is a plain name, and the step."""
    name = type(exc).__name__
    return Failure(name if _TYPE_NAME.fullmatch(name) else "Exception", _step_name(step_name))


# The comparison's own stages, which the line names when one of them fails: noting
# how the graph's run ended, noting how the typed run failed, comparing the two
# final states, and building the line.
OWN_STAGES = ("served", "typed", "finish", "line")


def own_failure(exc: BaseException, stage: str) -> Failure:
    """A failure of the comparison's own work: its type's name and the stage, never its message."""
    name = type(exc).__name__
    return Failure(
        name if _TYPE_NAME.fullmatch(name) else "Exception",
        stage if stage in OWN_STAGES else "other",
    )


def outcome(state: Any) -> str:
    """How a scan ended: decided, no_decision or failed."""
    if not isinstance(state, dict) or state.get("status") == nodes.FAILED:
        return "failed"
    return "decided" if state.get("governance_verdict") in VERDICTS else "no_decision"


def _matching(pattern: "re.Pattern[str]", value: Any) -> Optional[str]:
    return value if isinstance(value, str) and pattern.fullmatch(value) else None


def _record_hash(record: Any) -> Optional[str]:
    hashes = record.get("hashes") if isinstance(record, dict) else None
    return _matching(_RECORD_HASH, hashes.get("record") if isinstance(hashes, dict) else None)


def _as_of(record: Any) -> Optional[str]:
    scan = record.get("scan") if isinstance(record, dict) else None
    return _matching(_AS_OF, scan.get("as_of") if isinstance(scan, dict) else None)


def _path(state_outcome: str, record: Any, ms: Any, error: Optional[Failure]) -> Dict[str, Any]:
    return {
        "outcome": state_outcome if state_outcome in OUTCOMES else "failed",
        "sealed": record is not None,
        "ms": ms if isinstance(ms, int) else None,
        "error": None if error is None else {"type": error.type, "step": error.step},
    }


def _compare_error(error: Optional[Failure]) -> Optional[Dict[str, str]]:
    if error is None:
        return None
    return {
        "type": error.type if _TYPE_NAME.fullmatch(str(error.type)) else "Exception",
        "stage": error.step if error.step in OWN_STAGES else "other",
    }


def summary(comparison: Comparison) -> Dict[str, Any]:
    """The logged line: how each path ended, the steps, counts and masked places, no value.

    ``served_record`` is the hash of the record the scan stored; ``typed_record``
    and ``typed_as_of`` are the typed run's record's hash and time, which with
    the stored record are enough to rebuild that record offline.
    ``compare_error`` is a failure of the comparison's own work, by type and
    stage (OWN_STAGES). With it set the comparison did not finish: ``same`` is
    false, and a field that stage or a later one writes may hold its default.
    When the stage is ``line`` the line could not be built, and every other
    field holds its default and says nothing of the scan.
    """
    logs = {level: 0 for level in LEVELS}
    for level, count in comparison.typed_logs.items():
        key = level if level in LEVELS else "OTHER"
        logs[key] = logs.get(key, 0) + count
    return {
        "same": comparison.same,
        "served": _path(
            comparison.served_outcome,
            comparison.served_record,
            comparison.served_ms,
            comparison.served_error,
        ),
        "typed": {
            **_path(
                comparison.typed_outcome,
                comparison.typed_record,
                comparison.typed_ms,
                comparison.error,
            ),
            "logs": logs,
        },
        "compare_ms": comparison.compare_ms if isinstance(comparison.compare_ms, int) else None,
        "old_steps": [_step_name(name) for name in comparison.old_steps],
        "new_steps": [_step_name(name) for name in comparison.new_steps],
        "rerun": [_step_name(name) for name in comparison.rerun],
        "replayed": [_step_name(name) for name in comparison.replayed],
        "differences": len(comparison.differences),
        "where": [masked(d.where) for d in comparison.differences[:MAX_LOGGED]],
        "served_record": _record_hash(comparison.served_record),
        "typed_record": _record_hash(comparison.typed_record),
        "typed_as_of": _as_of(comparison.typed_record),
        "compare_error": _compare_error(comparison.compare_error),
    }


# --- keeping the typed run's log records out ----------------------------------------

# The counts of the typed run in progress in this context, or None outside it.
_TYPED_RUN_LOGS: "contextvars.ContextVar[Optional[Dict[str, int]]]" = contextvars.ContextVar(
    "extensionshield_typed_run_logs", default=None
)


class _TypedRunLogs(logging.Filter):
    """Drops a log record emitted inside the typed run and counts it once, by level.

    It sits on every logger, so such a record is dropped where it is made,
    before any handler or anything that wraps the handlers (an error reporter's
    logging integration) sees it, and on every handler, for a logger made
    since.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        counts = _TYPED_RUN_LOGS.get()
        if counts is None:
            return True
        if not getattr(record, "_typed_run_counted", False):
            record._typed_run_counted = True
            counts[record.levelname] = counts.get(record.levelname, 0) + 1
        return False


_KEEP_OUT = _TypedRunLogs()


def _keep_typed_run_logs_out() -> None:
    """Put the filter on every logger there is and on every handler a record can reach.

    Each logger's own and the root's, and the last resort, which prints a
    warning when no handler is set.
    """
    loggers: List[logging.Logger] = [logging.getLogger()]
    for _ in range(3):
        try:
            known = list(logging.Logger.manager.loggerDict.values())
            break
        except RuntimeError:  # another thread added a logger meanwhile
            known = []
    loggers.extend(each for each in known if isinstance(each, logging.Logger))
    filtered: List[logging.Filterer] = list(loggers)
    for each in loggers:
        filtered.extend(each.handlers)
    if logging.lastResort is not None:
        filtered.append(logging.lastResort)
    for each in filtered:
        if _KEEP_OUT not in each.filters:
            each.addFilter(_KEEP_OUT)


def _ms(since: float, own_s: float = 0.0) -> int:
    """Milliseconds since ``since``, less ``own_s`` seconds of the comparison's own work."""
    return max(0, int(round((time.perf_counter() - since - own_s) * 1000)))


# --- the run --------------------------------------------------------------------


class _Recorder:
    """The graph's steps, each recording a copy of the state it is given and its Step."""

    def __init__(self) -> None:
        self.calls: Dict[str, Tuple[Dict[str, Any], Step]] = {}
        self.order: List[str] = []
        self.broken: Optional[Failure] = None
        # The step the graph is in or last started.
        self.current: Optional[str] = None
        # Seconds of the comparison's own work so far: these copies, then every check.
        self.own_s = 0.0

    def wrap(self, name: str, run: StepFunction) -> StepFunction:
        """``run``, recording a copy of the state it is given and of the Step it returns."""

        def recorded(state: Dict[str, Any]) -> Step:
            self.current = name
            given = self._copy(name, state)
            result = run(state)
            kept = self._copy(name, result)
            self.order.append(name)
            if given is not None and kept is not None:
                self.calls[name] = (given, kept)
            return result

        recorded.__name__ = run.__name__
        recorded.__qualname__ = run.__qualname__
        recorded.__doc__ = run.__doc__
        return recorded

    def _copy(self, name: str, value: Any) -> Any:
        started = time.perf_counter()
        try:
            return copy.deepcopy(value)
        except Exception as exc:  # pylint: disable=broad-except
            self.broken = self.broken or failure(exc, name)
            return None
        finally:
            self.own_s += time.perf_counter() - started

    def check(self, comparison: Comparison, old: Any, new: Any, where: str) -> None:
        """Add the differences between ``old`` and ``new`` to ``comparison``, timed as its own."""
        started = time.perf_counter()
        try:
            comparison.differences.extend(differences(old, new, where=where))
        finally:
            self.own_s += time.perf_counter() - started

    def steps(self, steps: Mapping[str, StepFunction]) -> Dict[str, StepFunction]:
        """Every step in ``steps``, recording."""
        return {name: self.wrap(name, run) for name, run in steps.items()}


def _typed_cleanup(state: Dict[str, Any], answer: Step) -> Step:
    """Cleanup for the typed run: the graph's file work, and the typed run's own record.

    The graph's cleanup listed the unpacked files and deleted the download, so
    the typed run is given that answer and deletes nothing. Its record is not
    copied from the graph: it is sealed from the typed run's own state (its
    decision, the package's intake and identity, the runs and the status), as
    cleanup seals it, naming the typed coordinator.
    """
    update = dict(answer.update or {})
    update["evidence_record"] = nodes.sealed_record(state, evidence_record.TYPED)
    return Step(answer.goto, update)


def _lockstep(
    recorder: _Recorder, comparison: Comparison, steps: Mapping[str, StepFunction]
) -> Dict[str, StepFunction]:
    """The typed run's steps: each checks its input, then answers from the graph or runs again."""

    def make(name: str, run: StepFunction) -> Callable[[Dict[str, Any]], Step]:
        def checked(state: Dict[str, Any]) -> Step:
            comparison.typed_step = name
            # Whatever the typed run's steps log is a second copy of the graph's:
            # kept out of the logs and counted (_TypedRunLogs).
            token = _TYPED_RUN_LOGS.set(comparison.typed_logs)
            try:
                if name not in recorder.calls:
                    raise RuntimeError("the graph did not run this step")
                given, answer = recorder.calls[name]
                recorder.check(comparison, given, state, f"{name}.input")
                if name in REPLAYED:
                    comparison.replayed.append(name)
                    replayed = copy.deepcopy(answer)
                    if name == step.CLEANUP_NODE:
                        return _typed_cleanup(state, replayed)
                    return replayed
                comparison.rerun.append(name)
                result = run(state)
                recorder.check(comparison, answer.goto, result.goto, f"{name}.goto")
                recorder.check(
                    comparison, answer.update or {}, result.update or {}, f"{name}.update"
                )
                return result
            finally:
                _TYPED_RUN_LOGS.reset(token)

        checked.__name__ = run.__name__
        return checked

    return {name: make(name, run) for name, run in steps.items()}


class ComparePipeline:
    """Compare mode. ``invoke`` and ``ainvoke`` are called as the graph's and return its state.

    They raise only the graph's own exception. A failure of the typed run, or of
    the comparison's own work after the graph has served, is in the line, and the
    graph's state is returned all the same.
    """

    def __init__(self, steps: Optional[Mapping[str, StepFunction]] = None):
        self.steps: Mapping[str, StepFunction] = STEPS if steps is None else steps
        self.last: Optional[Comparison] = None

    def _graph(self, recorder: _Recorder):
        from extension_shield.workflow.graph import (  # pylint: disable=import-outside-toplevel
            build_graph,
        )

        return build_graph(steps=recorder.steps(self.steps))

    def _served(
        self, comparison: Comparison, recorder: _Recorder, served: Dict[str, Any], started: float
    ) -> bool:
        """Note how the graph's run ended; True when the typed run can be checked against it."""
        comparison.served_ms = _ms(started, recorder.own_s)
        comparison.served_outcome = outcome(served)
        comparison.served_record = (
            served.get("evidence_record") if isinstance(served, dict) else None
        )
        comparison.old_steps = list(recorder.order)
        if recorder.broken:
            comparison.error = recorder.broken
            comparison.typed_outcome = "failed"
            return False
        _keep_typed_run_logs_out()
        return True

    @staticmethod
    def _guarded(comparison: Comparison, stage: str, work: Callable[[], Any]) -> Any:
        """``work()``, the comparison's own: a failure is kept for the line, never raised.

        The first failure is the one kept. ``None`` stands for the answer of work
        that failed.
        """
        try:
            return work()
        except Exception as exc:  # pylint: disable=broad-except
            if comparison.compare_error is None:
                comparison.compare_error = own_failure(exc, stage)
            return None

    def _served_failed(
        self, comparison: Comparison, recorder: _Recorder, exc: BaseException, started: float
    ) -> None:
        """The graph raised: noted for the line. The caller raises the graph's exception."""
        comparison.served_ms = _ms(started, recorder.own_s)
        comparison.served_error = failure(exc, recorder.current)
        comparison.old_steps = list(recorder.order)

    def _typed_failed(
        self,
        comparison: Comparison,
        recorder: _Recorder,
        exc: BaseException,
        checking: Tuple[float, float],
    ) -> None:
        comparison.typed_ms = _ms(checking[0], recorder.own_s - checking[1])
        comparison.error = failure(exc, comparison.typed_step)
        comparison.typed_outcome = "failed"

    def _finish(
        self,
        comparison: Comparison,
        recorder: _Recorder,
        served: Dict[str, Any],
        typed: Any,
        checking: Tuple[float, float],
    ) -> None:
        comparison.typed_ms = _ms(checking[0], recorder.own_s - checking[1])
        comparison.new_steps = [call.name for call in typed.steps]
        comparison.typed_outcome = outcome(typed.state)
        comparison.typed_record = typed.state.get("evidence_record")
        started = time.perf_counter()
        try:
            comparison.differences.extend(path_differences(served, typed.state))
        finally:
            recorder.own_s += time.perf_counter() - started

    def _log(self, comparison: Comparison, recorder: _Recorder) -> None:
        """Log the line. Never raises.

        A line that cannot be built is logged in its shortest form: the failure
        alone, with every other field at its default. The line is built once to
        find such a failure, then again where it is logged, so that the logged
        value is the one the log check lists.
        """
        try:
            comparison.compare_ms = int(round(recorder.own_s * 1000))
            json.dumps(summary(comparison), sort_keys=True)
        except Exception as exc:  # pylint: disable=broad-except
            comparison.compare_error = own_failure(exc, "line")
            comparison = Comparison(compare_error=comparison.compare_error)
        try:
            logger.warning("[PIPELINE_COMPARE] %s", json.dumps(summary(comparison), sort_keys=True))
        except Exception:  # pylint: disable=broad-except
            pass  # No line: a window counts this scan's typed record as missing.

    def _typed(self, recorder: _Recorder, comparison: Comparison) -> TypedPipeline:
        return TypedPipeline(steps=_lockstep(recorder, comparison, self.steps))

    def _failed_graph(
        self, comparison: Comparison, recorder: _Recorder, exc: BaseException, started: float
    ) -> None:
        """The graph raised: note it and log the line, neither of which raises.

        The caller's bare ``raise`` then raises the graph's own exception.
        """
        self._guarded(
            comparison, "served", lambda: self._served_failed(comparison, recorder, exc, started)
        )
        self._guarded(comparison, "line", lambda: self._log(comparison, recorder))

    def _failed_typed_run(
        self,
        comparison: Comparison,
        recorder: _Recorder,
        exc: BaseException,
        checking: Tuple[float, float],
    ) -> None:
        # Known before it is noted, so the line says so even if noting it fails.
        comparison.typed_outcome = "failed"
        self._guarded(
            comparison, "typed", lambda: self._typed_failed(comparison, recorder, exc, checking)
        )

    def invoke(self, initial: Mapping[str, Any]) -> Dict[str, Any]:
        """As ``ainvoke``, with every step in this thread."""
        recorder, comparison = _Recorder(), Comparison()
        self.last = comparison
        started = time.perf_counter()
        try:
            served = self._graph(recorder).invoke(initial)
        except Exception as exc:
            self._failed_graph(comparison, recorder, exc, started)
            raise
        # From here on the graph has served: whatever fails is the comparison's
        # own, is kept for the line, and the graph's state is returned.
        if self._guarded(
            comparison, "served", lambda: self._served(comparison, recorder, served, started)
        ):
            checking = (time.perf_counter(), recorder.own_s)
            try:
                typed = self._typed(recorder, comparison).run(initial)
            except Exception as exc:  # pylint: disable=broad-except
                self._failed_typed_run(comparison, recorder, exc, checking)
            else:
                self._guarded(
                    comparison,
                    "finish",
                    lambda: self._finish(comparison, recorder, served, typed, checking),
                )
        self._guarded(comparison, "line", lambda: self._log(comparison, recorder))
        return served

    async def ainvoke(self, initial: Mapping[str, Any]) -> Dict[str, Any]:
        """Scan through the graph, check the typed coordinator, return the graph's state."""
        recorder, comparison = _Recorder(), Comparison()
        self.last = comparison
        started = time.perf_counter()
        try:
            served = await self._graph(recorder).ainvoke(initial)
        except Exception as exc:
            self._failed_graph(comparison, recorder, exc, started)
            raise
        # From here on the graph has served: whatever fails is the comparison's
        # own, is kept for the line, and the graph's state is returned.
        if self._guarded(
            comparison, "served", lambda: self._served(comparison, recorder, served, started)
        ):
            checking = (time.perf_counter(), recorder.own_s)
            try:
                typed = await self._typed(recorder, comparison).arun(initial)
            except Exception as exc:  # pylint: disable=broad-except
                self._failed_typed_run(comparison, recorder, exc, checking)
            else:
                # The final comparison runs on the event loop: once for each
                # scan, and only in compare mode.
                self._guarded(
                    comparison,
                    "finish",
                    lambda: self._finish(comparison, recorder, served, typed, checking),
                )
        self._guarded(comparison, "line", lambda: self._log(comparison, recorder))
        return served
